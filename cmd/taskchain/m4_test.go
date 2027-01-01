package main

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

func writePassFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEncryptedKeyCLI(t *testing.T) {
	dir := t.TempDir()
	passPath := writePassFile(t, dir, "pass.txt", "s3cret passphrase\n")
	wrongPath := writePassFile(t, dir, "wrong.txt", "wrong passphrase\n")
	keyPath := filepath.Join(dir, "enc.seed")

	code, out, errOut := runCLI("keygen", "-o", keyPath, "-passphrase-file", passPath)
	if code != 0 {
		t.Fatalf("keygen encrypted exit %d: %s", code, errOut)
	}
	pubHex := strings.TrimSpace(out)
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(raw), "taskchain-ed25519-seed-v2\n") {
		t.Fatalf("keygen did not write v2: %q", raw[:minInt(len(raw), 40)])
	}
	if len(strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")) != 7 {
		t.Fatalf("encrypted seed file is not 7 lines: %q", raw)
	}
	// The passphrase is not needed to leave the public key on disk; load it
	// with the passphrase.
	k, err := keys.LoadWithPassphrase(keyPath, []byte("s3cret passphrase"))
	if err != nil {
		t.Fatalf("load encrypted keygen output: %v", err)
	}
	if hex.EncodeToString(k.PublicBytes()) != pubHex {
		t.Fatalf("keygen stdout public key mismatch")
	}
	// keygen with a passphrase file but no -o refuses to print a plaintext seed.
	if code, _, _ := runCLI("keygen", "-passphrase-file", passPath); code != 5 {
		t.Fatalf("keygen -passphrase-file without -o exit %d, want 5", code)
	}
	// Encrypted key without passphrase fails closed.
	factsPath := draftFile(t, dir, "facts.json", factsDraft())
	code, _, errOut = runCLI("bind", "-k", keyPath, "--party", "P", "--draft", factsPath)
	if code != 4 || !strings.Contains(errOut, "passphrase") {
		t.Fatalf("bind without passphrase exit %d (%s), want 4", code, errOut)
	}
	// Wrong passphrase fails closed with a clear error, exit 4.
	code, _, errOut = runCLI("bind", "-k", keyPath, "--party", "P", "--draft", factsPath, "-passphrase-file", wrongPath)
	if code != 4 || !strings.Contains(errOut, "wrong passphrase") {
		t.Fatalf("bind wrong passphrase exit %d (%s), want 4 wrong passphrase", code, errOut)
	}

	// bind with the encrypted key works transparently.
	code, out, errOut = runCLI("bind", "-k", keyPath, "-passphrase-file", passPath, "--party", "P", "--node", "n1", "--draft", factsPath)
	if code != 0 {
		t.Fatalf("bind encrypted exit %d: %s", code, errOut)
	}
	if _, err := record.Parse([]byte(out)); err != nil {
		t.Fatalf("bind output: %v", err)
	}

	// sign with an encrypted key.
	termsDig := make([]byte, 32)
	termsDig[0] = 1
	bindingDig := make([]byte, 32)
	bindingDig[0] = 2
	prevDig := hex.EncodeToString(make([]byte, 32))
	reportDraft := map[string]any{
		"type": "report", "item": "item-1", "terms": hx(termsDig),
		"binding": hx(bindingDig), "prev": []any{prevDig},
		"hlevel": 1, "blevel": 1, "point": "completion", "basis": prevDig,
		"body": map[string]any{"text": hx([]byte("done"))},
	}
	reportPath := draftFile(t, dir, "report.json", reportDraft)
	code, out, errOut = runCLI("sign", "-k", keyPath, "-passphrase-file", passPath, "--draft", reportPath)
	if code != 0 {
		t.Fatalf("sign encrypted exit %d: %s", code, errOut)
	}
	// Correct public key from the keygen output signed it.
	if strings.TrimSpace(out) == "" {
		t.Fatal("sign encrypted wrote no record")
	}
	signed, err := record.Parse([]byte(out))
	if err != nil {
		t.Fatalf("sign output: %v", err)
	}
	if hex.EncodeToString(signed.Header.Signer[:]) != pubHex {
		t.Fatal("signer is not the encrypted key's public key")
	}

	// grant and withdraw accept the encrypted key too.
	dataDig := make([]byte, 32)
	dataDig[0] = 9
	grantDraft := map[string]any{
		"type": "grant", "item": "item-1", "terms": hx(termsDig),
		"binding": hx(bindingDig), "hlevel": 1, "blevel": 1,
		"grantee": pubHex, "count": 3, "source": hx(make([]byte, 32)),
		"revocation": 1, "lifetime": map[string]any{"kind": 0},
		"body": map[string]any{
			"scope": map[string]any{
				"item": "item-1", "terms": hx(termsDig),
				"acts": []any{
					map[string]any{"act": 1, "role": "analyst"},
					map[string]any{"act": 2, "level": 1},
				},
				"data": []any{hx(dataDig)},
			},
		},
	}
	grantPath := draftFile(t, dir, "grant.json", grantDraft)
	code, out, errOut = runCLI("grant", "-k", keyPath, "-passphrase-file", passPath, "--draft", grantPath)
	if code != 0 {
		t.Fatalf("grant encrypted exit %d: %s", code, errOut)
	}
	grantRec, err := record.Parse([]byte(out))
	if err != nil {
		t.Fatalf("grant output: %v", err)
	}
	gd := grantRec.Digest()
	withdrawDraft := map[string]any{
		"type": "withdrawal", "item": "item-1", "terms": hx(termsDig),
		"binding": hx(bindingDig), "hlevel": 1, "blevel": 1,
		"grant": hx(gd[:]),
		"body":  map[string]any{"reason": hx([]byte("revoked"))},
	}
	withdrawPath := draftFile(t, dir, "withdraw.json", withdrawDraft)
	code, out, errOut = runCLI("withdraw", "-k", keyPath, "-passphrase-file", passPath, "--draft", withdrawPath)
	if code != 0 {
		t.Fatalf("withdraw encrypted exit %d: %s", code, errOut)
	}
	if _, err := record.Parse([]byte(out)); err != nil {
		t.Fatalf("withdraw output: %v", err)
	}

	// The env var fallback works and the flag takes precedence.
	t.Setenv("TASKCHAIN_PASSPHRASE_FILE", passPath)
	code, _, errOut = runCLI("sign", "-k", keyPath, "--draft", reportPath)
	if code != 0 {
		t.Fatalf("sign via env passphrase exit %d: %s", code, errOut)
	}
	t.Setenv("TASKCHAIN_PASSPHRASE_FILE", wrongPath)
	code, _, errOut = runCLI("sign", "-k", keyPath, "-passphrase-file", passPath, "--draft", reportPath)
	if code != 0 {
		t.Fatalf("flag should override env: exit %d: %s", code, errOut)
	}

	// A plaintext version-1 key still works with these commands.
	v1Path := filepath.Join(dir, "v1.seed")
	if err := keys.Save(v1Path, k); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI("sign", "-k", v1Path, "--draft", reportPath)
	if code != 0 {
		t.Fatalf("v1 key sign exit %d: %s", code, errOut)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
