package keys

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const rfcSeedHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
const rfcPubHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"

func TestRFCSeedAndSignVerify(t *testing.T) {
	seed, err := hex.DecodeString(rfcSeedHex)
	if err != nil {
		t.Fatal(err)
	}
	k, err := FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public()
	if got := hex.EncodeToString(pub[:]); got != rfcPubHex {
		t.Fatalf("pub = %s, want %s", got, rfcPubHex)
	}
	msg := []byte("test message")
	sig := k.Sign(msg)
	if len(sig) != 64 {
		t.Fatalf("sig len %d", len(sig))
	}
	if !Verify(pub[:], msg, sig) {
		t.Fatal("valid signature rejected")
	}
	if !k.Verify(msg, sig) {
		t.Fatal("key verify rejected")
	}
	sig[0] ^= 1
	if Verify(pub[:], msg, sig) {
		t.Fatal("corrupted signature accepted")
	}
}

func TestSmallOrderRejected(t *testing.T) {
	msg := []byte("hello")
	sig := make([]byte, 64)
	// Identity point public key (order 1).
	identity, _ := hex.DecodeString("0100000000000000000000000000000000000000000000000000000000000000")
	if Verify(identity, msg, sig) {
		t.Fatal("identity public key accepted")
	}
	// Order-2 point.
	order2, _ := hex.DecodeString("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
	if Verify(order2, msg, sig) {
		t.Fatal("order-2 public key accepted")
	}
	// Order-8 point.
	order8, _ := hex.DecodeString("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05")
	if Verify(order8, msg, sig) {
		t.Fatal("order-8 public key accepted")
	}
}

func TestNonCanonicalSignatureRejected(t *testing.T) {
	seed, _ := hex.DecodeString(rfcSeedHex)
	k, _ := FromSeed(seed)
	msg := []byte("non-canonical")
	sig := k.Sign(msg)
	pub := k.Public()
	// S = L is non-canonical (must be < L).
	l, _ := hex.DecodeString("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
	bad := append([]byte(nil), sig...)
	copy(bad[32:], l)
	if Verify(pub[:], msg, bad) {
		t.Fatal("signature with S == L accepted")
	}
	// R encoding with y >= p is non-canonical (all 0xff lower bits).
	badR := append([]byte(nil), sig...)
	for i := 0; i < 32; i++ {
		badR[i] = 0xff
	}
	if Verify(pub[:], msg, badR) {
		t.Fatal("signature with non-canonical R accepted")
	}
}

func TestSeedFileFormatAndPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key.seed")
	seed, _ := hex.DecodeString(rfcSeedHex)
	k, _ := FromSeed(seed)
	if err := Save(path, k); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := "taskchain-ed25519-seed-v1\n" + rfcSeedHex + "\n"
	if string(data) != want {
		t.Fatalf("file contents:\n%q\nwant\n%q", data, want)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o, want 600", info.Mode().Perm())
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Public() != k.Public() {
		t.Fatal("loaded key mismatch")
	}
	// Group/world readable is refused.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted mode 0644")
	}
	// Any mode with no group/other bits is accepted, including 0400.
	if err := os.Chmod(path, 0o400); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load rejected mode 0400: %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted mode 0640")
	}
	// Malformed content refused.
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.ToUpper(want)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted uppercase hex")
	}
}

func TestGenerate(t *testing.T) {
	a, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if a.Public() == b.Public() {
		t.Fatal("Generate returned identical keys")
	}
	sig := a.Sign([]byte("x"))
	if !a.Verify([]byte("x"), sig) {
		t.Fatal("generated key cannot verify")
	}
}
