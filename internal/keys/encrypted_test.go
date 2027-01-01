package keys

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testKey(t *testing.T) *Key {
	t.Helper()
	seed, err := hex.DecodeString(rfcSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	k, err := FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestEncryptedRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k.seed")
	k := testKey(t)
	pass := []byte("correct horse battery staple\nwith two lines")
	if err := SaveEncrypted(path, k, pass); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %04o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("taskchain-ed25519-seed-v2\n")) {
		t.Fatalf("missing v2 header: %q", data[:min(len(data), 40)])
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 7 {
		t.Fatalf("want 7 lines, got %d", len(lines))
	}
	if lines[1] != "kdf pbkdf2-hmac-sha256" || lines[4] != "cipher aes-256-gcm" {
		t.Fatalf("unexpected parameter lines: %q %q", lines[1], lines[4])
	}
	if lines[2] != "iter 600000" {
		t.Fatalf("iter line %q", lines[2])
	}
	if len(lines[3]) != len("salt ")+32 || len(lines[5]) != len("nonce ")+24 || len(lines[6]) != len("ct ")+96 {
		t.Fatalf("wrong field lengths: %q %q %q", lines[3], lines[5], lines[6])
	}
	// Insecure permissions are refused.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWithPassphrase(path, pass); err == nil {
		t.Fatal("load accepted mode 0644")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadWithPassphrase(path, pass)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Seed() != k.Seed() || loaded.Public() != k.Public() {
		t.Fatal("decrypted key mismatch")
	}
	sig := loaded.Sign([]byte("msg"))
	if !loaded.Verify([]byte("msg"), sig) {
		t.Fatal("decrypted key cannot verify")
	}
	// Fresh salt and nonce on each save.
	if err := SaveEncrypted(path, k, pass); err != nil {
		t.Fatal(err)
	}
	data2, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(data, data2) {
		t.Fatal("two encrypted encodings share salt/nonce or ciphertext")
	}
	if _, err := LoadWithPassphrase(path, pass); err != nil {
		t.Fatalf("reload: %v", err)
	}
}

func TestEncryptedWrongPassphrase(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k.seed")
	k := testKey(t)
	if err := SaveEncrypted(path, k, []byte("right passphrase")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWithPassphrase(path, []byte("wrong passphrase")); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase error = %v, want ErrWrongPassphrase", err)
	}
	// No passphrase through Load or LoadWithPassphrase(nil).
	if _, err := Load(path); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("Load error = %v, want ErrPassphraseRequired", err)
	}
	if _, err := LoadWithPassphrase(path, nil); !errors.Is(err, ErrPassphraseRequired) {
		t.Fatalf("LoadWithPassphrase(nil) error = %v, want ErrPassphraseRequired", err)
	}
	// Empty passphrase is rejected at encode time.
	if _, err := EncodeEncrypted(k, nil, DefaultIterations); err == nil {
		t.Fatal("encrypted with empty passphrase")
	}
}

func TestEncryptedTruncatedAndTampered(t *testing.T) {
	k := testKey(t)
	pass := []byte("passphrase")
	data, err := EncodeEncrypted(k, pass, MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(data); i++ {
		if _, err := ParseEncryptedSeedFile(data[:i], pass); err == nil {
			t.Fatalf("truncated file (%d bytes) accepted", i)
		}
	}
	if _, err := ParseEncryptedSeedFile(append(append([]byte(nil), data...), '\n'), pass); err == nil {
		t.Fatal("extra trailing line accepted")
	}
	// Flipping a ciphertext byte fails authentication.
	tampered := append([]byte(nil), data...)
	idx := bytes.Index(tampered, []byte("ct ")) + 3
	tampered[idx] = '0'
	if tampered[idx] == data[idx] {
		tampered[idx] = '1'
	}
	if _, err := ParseEncryptedSeedFile(tampered, pass); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("tampered ciphertext error = %v, want ErrWrongPassphrase", err)
	}
	// Flipping a header byte changes the associated data, so GCM rejects.
	tampered = append([]byte(nil), data...)
	hi := bytes.Index(tampered, []byte("iter ")) + len("iter ")
	if tampered[hi] == '2' {
		tampered[hi] = '3'
	} else {
		tampered[hi] = '2'
	}
	if _, err := ParseEncryptedSeedFile(tampered, pass); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("tampered header error = %v, want ErrWrongPassphrase", err)
	}
	// CRLF rejected.
	crlf := bytes.ReplaceAll(data, []byte("\n"), []byte("\r\n"))
	if _, err := ParseEncryptedSeedFile(crlf, pass); err == nil {
		t.Fatal("CRLF file accepted")
	}
}

func TestEncryptedParameterVersionRejection(t *testing.T) {
	k := testKey(t)
	pass := []byte("passphrase")
	data, err := EncodeEncrypted(k, pass, MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	replace := func(old, new string) []byte {
		if !bytes.Contains(data, []byte(old)) {
			t.Fatalf("test setup: %q not found", old)
		}
		return bytes.Replace(data, []byte(old), []byte(new), 1)
	}
	cases := []struct {
		name string
		file []byte
	}{
		{"kdf", replace("kdf pbkdf2-hmac-sha256", "kdf scrypt")},
		{"cipher", replace("cipher aes-256-gcm", "cipher chacha20-poly1305")},
		{"iter-low", replace("iter "+itoa(MinIterations), "iter 99999")},
		{"iter-high", replace("iter "+itoa(MinIterations), "iter 10000001")},
		{"iter-zero", replace("iter "+itoa(MinIterations), "iter 0")},
		{"iter-nonnumeric", replace("iter "+itoa(MinIterations), "iter many")},
		{"header-v3", replace(EncryptedHeader, "taskchain-ed25519-seed-v3")},
		{"missing-cipher", []byte(strings.Replace(string(data), "cipher aes-256-gcm\n", "", 1))},
		{"bad-salt", replace("salt "+hex.EncodeToString(dataSalt(t, data)), "salt "+strings.Repeat("00", SaltSize))},
	}
	for _, tc := range cases {
		if _, err := ParseEncryptedSeedFile(tc.file, pass); err == nil {
			t.Errorf("%s: rejected parameter/file accepted", tc.name)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func dataSalt(t *testing.T, data []byte) []byte {
	t.Helper()
	line := ""
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, "salt ") {
			line = strings.TrimPrefix(l, "salt ")
		}
	}
	b, err := hex.DecodeString(line)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestV1StillReadableWithPassphraseAPI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k.seed")
	k := testKey(t)
	if err := Save(path, k); err != nil {
		t.Fatal(err)
	}
	for _, pass := range [][]byte{nil, []byte("ignored")} {
		got, err := LoadWithPassphrase(path, pass)
		if err != nil {
			t.Fatalf("v1 load with pass=%q: %v", pass, err)
		}
		if got.Seed() != k.Seed() {
			t.Fatal("v1 key mismatch")
		}
	}
}
