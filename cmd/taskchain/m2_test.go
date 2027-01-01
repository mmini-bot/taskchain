package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

func saveTestKey(t *testing.T, k *keys.Key, path string) {
	t.Helper()
	if err := keys.Save(path, k); err != nil {
		t.Fatal(err)
	}
}

func draftFile(t *testing.T, dir, name string, v any) string {
	t.Helper()
	data, err := canon.EncodeJSON(v)
	if err != nil {
		t.Fatalf("encode draft: %v", err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func hx(b []byte) string { return hex.EncodeToString(b) }

func independentDigest(t *testing.T, rec *record.Record) [32]byte {
	t.Helper()
	h := sha256.New()
	h.Write([]byte("taskchain/v1/rec/" + rec.Header.Type.Name()))
	h.Write([]byte{0})
	h.Write(rec.HeaderBytes())
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func factsDraft() map[string]any {
	facts := []any{}
	for i := 0; i < 6; i++ {
		facts = append(facts, map[string]any{"mark": 2})
	}
	return map[string]any{"facts": facts}
}

func TestKeygenCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "new.seed")
	code, out, errOut := runCLI("keygen", "-o", path)
	if code != 0 {
		t.Fatalf("keygen -o exit %d: %s", code, errOut)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("keygen mode %04o, want 0600", info.Mode().Perm())
	}
	k, err := keys.Load(path)
	if err != nil {
		t.Fatalf("load keygen output: %v", err)
	}
	pub := k.Public()
	if strings.TrimSpace(out) != hex.EncodeToString(pub[:]) {
		t.Fatalf("keygen stdout %q, want public key", out)
	}
	// Without -o the seed file content is written to stdout.
	code, out, errOut = runCLI("keygen")
	if code != 0 {
		t.Fatalf("keygen exit %d: %s", code, errOut)
	}
	k2, err := keys.ParseSeedFile([]byte(out))
	if err != nil {
		t.Fatalf("keygen stdout seed file: %v", err)
	}
	if k2.Public() == k.Public() {
		t.Fatal("two keygen runs produced the same key")
	}
	if code, _, _ := runCLI("keygen", "extra"); code != 5 {
		t.Fatalf("keygen extra args exit %d, want 5", code)
	}
}

func TestBindSignGrantWithdrawCLI(t *testing.T) {
	dir := t.TempDir()
	key := mustKey(t, 7)
	keyPath := filepath.Join(dir, "k.seed")
	saveTestKey(t, key, keyPath)
	pub := key.Public()

	// bind
	factsPath := draftFile(t, dir, "facts.json", factsDraft())
	code, out, errOut := runCLI("bind", "-k", keyPath, "--party", "P", "--node", "node-1", "--draft", factsPath)
	if code != 0 {
		t.Fatalf("bind exit %d: %s", code, errOut)
	}
	bindRec, err := record.Parse([]byte(out))
	if err != nil {
		t.Fatalf("bind record: %v", err)
	}
	if bindRec.Header.Type != record.TypeBinding || bindRec.Header.Party != "P" ||
		!bindRec.Header.NodeSet || bindRec.Header.Node != "node-1" {
		t.Fatalf("unexpected binding header: %+v", bindRec.Header)
	}
	if bindRec.Header.Signer != pub || bindRec.Header.HLevel != 1 || bindRec.Header.BLevel != 1 {
		t.Fatalf("binding signer/levels: %+v", bindRec.Header)
	}
	bb := bindRec.Payload.(*record.BindingBody)
	if len(bb.Facts) != 6 || len(bb.Salt) != 16 {
		t.Fatalf("binding body facts=%d salt=%d", len(bb.Facts), len(bb.Salt))
	}
	if bindRec.Digest() != independentDigest(t, bindRec) {
		t.Fatal("binding digest mismatch")
	}

	// bind with an inline roster descriptor and version override
	roster := map[string]any{
		"kind": 1, "issuer": hx(pub[:]), "id": "org-1", "version": 1,
		"digest": hx(make([]byte, 32)), "entry": "P",
	}
	rdata, _ := canon.EncodeJSON(roster)
	rosterPath := filepath.Join(dir, "roster.json")
	if err := os.WriteFile(rosterPath, rdata, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI("bind", "-k", keyPath, "--party", "P", "-r", rosterPath, "-v", "2", "--draft", factsPath)
	if code != 0 {
		t.Fatalf("bind roster exit %d: %s", code, errOut)
	}
	rrec, err := record.Parse([]byte(out))
	if err != nil {
		t.Fatalf("bind roster record: %v", err)
	}
	if rrec.Header.Roster.Kind != 1 || rrec.Header.Roster.ID != "org-1" ||
		rrec.Header.Roster.Version != 2 || rrec.Header.Roster.Entry != "P" {
		t.Fatalf("roster header: %+v", rrec.Header.Roster)
	}

	// sign a report record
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
	reportOut := filepath.Join(dir, "report.tcr")
	code, stdout, errOut := runCLI("sign", "-k", keyPath, "--draft", reportPath, "-o", reportOut)
	if code != 0 {
		t.Fatalf("sign exit %d: %s", code, errOut)
	}
	if stdout != "" {
		t.Fatalf("sign -o wrote stdout: %q", stdout)
	}
	rbytes, err := os.ReadFile(reportOut)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := record.Parse(rbytes)
	if err != nil {
		t.Fatalf("signed report: %v", err)
	}
	if rec.Header.Type != record.TypeReport || rec.Header.ReportPoint != "completion" {
		t.Fatalf("report header: %+v", rec.Header)
	}
	if rec.Digest() != independentDigest(t, rec) {
		t.Fatal("report digest mismatch")
	}

	// grant
	dataDig := make([]byte, 32)
	dataDig[0] = 9
	grantDraft := map[string]any{
		"type": "grant", "item": "item-1", "terms": hx(termsDig),
		"binding": hx(bindingDig), "hlevel": 1, "blevel": 1,
		"grantee": hx(pub[:]), "count": 3, "source": hx(make([]byte, 32)),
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
	code, out, errOut = runCLI("grant", "-k", keyPath, "--draft", grantPath)
	if code != 0 {
		t.Fatalf("grant exit %d: %s", code, errOut)
	}
	grantRec, err := record.Parse([]byte(out))
	if err != nil {
		t.Fatalf("grant record: %v", err)
	}
	if grantRec.Header.Type != record.TypeGrant || grantRec.Header.GrantCount != 3 ||
		grantRec.Header.Grantee != pub || grantRec.Header.Revocation != 1 {
		t.Fatalf("grant header: %+v", grantRec.Header)
	}
	gb := grantRec.Payload.(*record.GrantBody)
	if gb.Scope.Item != "item-1" || len(gb.Scope.Acts) != 2 || len(gb.Scope.Data) != 1 {
		t.Fatalf("grant body: %+v", gb)
	}
	if grantRec.Digest() != independentDigest(t, grantRec) {
		t.Fatal("grant digest mismatch")
	}

	// withdraw
	withdrawDraft := map[string]any{
		"type": "withdrawal", "item": "item-1", "terms": hx(termsDig),
		"binding": hx(bindingDig), "hlevel": 1, "blevel": 1,
		"grant": hx(func() []byte { d := grantRec.Digest(); return d[:] }()),
		"body":  map[string]any{"reason": hx([]byte("revoked"))},
	}
	withdrawPath := draftFile(t, dir, "withdraw.json", withdrawDraft)
	code, out, errOut = runCLI("withdraw", "-k", keyPath, "--draft", withdrawPath)
	if code != 0 {
		t.Fatalf("withdraw exit %d: %s", code, errOut)
	}
	wRec, err := record.Parse([]byte(out))
	if err != nil {
		t.Fatalf("withdrawal record: %v", err)
	}
	if wRec.Header.Type != record.TypeWithdrawal || wRec.Header.Grant != grantRec.Digest() {
		t.Fatalf("withdrawal header: %+v", wRec.Header)
	}
	if wRec.Digest() != independentDigest(t, wRec) {
		t.Fatal("withdrawal digest mismatch")
	}

	// Wrong type for a typed subcommand is a format error.
	code, _, errOut = runCLI("grant", "-k", keyPath, "--draft", withdrawPath)
	if code != 4 || !strings.Contains(errOut, "F11") {
		t.Fatalf("grant on withdrawal draft exit %d (%s), want 4 F11", code, errOut)
	}

	// Insecure key permissions are refused.
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("sign", "-k", keyPath, "--draft", reportPath); code == 0 || !strings.Contains(errOut, "insecure") {
		t.Fatalf("insecure key accepted: exit %d (%s)", code, errOut)
	}
}

func TestDraftErrorsCLI(t *testing.T) {
	dir := t.TempDir()
	key := mustKey(t, 8)
	keyPath := filepath.Join(dir, "k.seed")
	saveTestKey(t, key, keyPath)

	unknownPath := draftFile(t, dir, "unknown.json", map[string]any{"type": "withdrawal", "bogus": 1})
	code, _, errOut := runCLI("sign", "-k", keyPath, "--draft", unknownPath)
	if code != 4 || !strings.Contains(errOut, "F05") {
		t.Fatalf("unknown field exit %d (%s), want 4 F05", code, errOut)
	}

	missingPath := filepath.Join(dir, "missing.json")
	if err := os.WriteFile(missingPath, []byte(`{"type":"withdrawal"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI("sign", "-k", keyPath, "--draft", missingPath)
	if code != 4 || !strings.Contains(errOut, "F06") {
		t.Fatalf("missing field exit %d (%s), want 4 F06", code, errOut)
	}

	nonCanonPath := filepath.Join(dir, "noncanon.json")
	if err := os.WriteFile(nonCanonPath, []byte("{\n  \"type\":\"withdrawal\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI("sign", "-k", keyPath, "--draft", nonCanonPath)
	if code != 4 || !strings.Contains(errOut, "F18") {
		t.Fatalf("non-canonical draft exit %d (%s), want 4 F18", code, errOut)
	}
	if code, _, _ := runCLI("sign", "-k", keyPath, "--draft", filepath.Join(dir, "absent.json")); code != 5 {
		t.Fatalf("missing draft file exit %d, want 5", code)
	}
}

func appendTestVarint(dst []byte, v int) []byte {
	var tmp [3]byte
	n := 0
	u := uint64(v)
	for {
		b := byte(u & 0x7f)
		u >>= 7
		if u != 0 {
			b |= 0x80
		}
		tmp[n] = b
		n++
		if u == 0 {
			break
		}
	}
	return append(dst, tmp[:n]...)
}

func TestBeforeCLI(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join("..", "..", "testdata", "fixtures", "f004-g1-transfer")
	bundleDir := filepath.Join(root, "readers", "H", "1", "bundle")
	trustDir := filepath.Join(root, "readers", "H", "1", "trust")
	keyData, err := os.ReadFile(filepath.Join(root, "keys", "A.seed"))
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "A.seed")
	if err := os.WriteFile(keyPath, keyData, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("before", bundleDir, "-t", trustDir, "-k", keyPath,
		"--item", "task-1", "--stage", "0", "--role", "analyst",
		"--act", "accept-role", "--category", "none")
	if code != 0 {
		t.Fatalf("before exit %d: %s\n%s", code, errOut, out)
	}
	if !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("before output: %s", out)
	}
	// Category unstated is unknown and blocks.
	code, out, _ = runCLI("before", bundleDir, "-t", trustDir, "-k", keyPath,
		"--item", "task-1", "--stage", "0", "--act", "accept-role")
	if code != 1 || !strings.Contains(out, `"decision":"block"`) {
		t.Fatalf("before without category: exit %d\n%s", code, out)
	}
}

func TestPackUnpackCLI(t *testing.T) {
	dir := t.TempDir()
	bundleDir := filepath.Join("..", "..", "testdata", "fixtures", "f004-g1-transfer", "readers", "H", "1", "bundle")
	container := filepath.Join(dir, "b.tcb")
	code, _, errOut := runCLI("pack", "-o", container, bundleDir)
	if code != 0 {
		t.Fatalf("pack exit %d: %s", code, errOut)
	}
	cdata, err := os.ReadFile(container)
	if err != nil {
		t.Fatal(err)
	}
	if string(cdata[:4]) != "TCB1" {
		t.Fatalf("container magic %q", cdata[:4])
	}
	unpacked := filepath.Join(dir, "unpacked")
	code, _, errOut = runCLI("unpack", container, unpacked)
	if code != 0 {
		t.Fatalf("unpack exit %d: %s", code, errOut)
	}
	srcDir := filepath.Join(bundleDir, "records")
	allEntries, err := os.ReadDir(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	var entries []os.DirEntry
	for _, e := range allEntries {
		if strings.HasSuffix(e.Name(), ".tcr") {
			entries = append(entries, e)
		}
	}
	dstEntries, err := os.ReadDir(filepath.Join(unpacked, "records"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(dstEntries) {
		t.Fatalf("unpacked %d records, want %d", len(dstEntries), len(entries))
	}
	for _, e := range entries {
		src, err := os.ReadFile(filepath.Join(srcDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		dst, err := os.ReadFile(filepath.Join(unpacked, "records", e.Name()))
		if err != nil {
			t.Fatalf("missing unpacked record %s: %v", e.Name(), err)
		}
		if string(src) != string(dst) {
			t.Fatalf("unpacked record %s differs", e.Name())
		}
	}
	// Repacking the unpacked bundle yields the identical container.
	container2 := filepath.Join(dir, "b2.tcb")
	code, _, errOut = runCLI("pack", "-o", container2, unpacked)
	if code != 0 {
		t.Fatalf("repack exit %d: %s", code, errOut)
	}
	cdata2, err := os.ReadFile(container2)
	if err != nil {
		t.Fatal(err)
	}
	if string(cdata) != string(cdata2) {
		t.Fatal("pack/unpack round trip not byte-identical")
	}
	// A container with a duplicate record is malformed.
	first, err := os.ReadFile(filepath.Join(srcDir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	var dup []byte
	dup = append(dup, "TCB1"...)
	dup = appendTestVarint(dup, 2)
	for i := 0; i < 2; i++ {
		dup = appendTestVarint(dup, len(first))
		dup = append(dup, first...)
	}
	dupPath := filepath.Join(dir, "dup.tcb")
	if err := os.WriteFile(dupPath, dup, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = runCLI("unpack", dupPath, filepath.Join(dir, "dupout"))
	if code != 4 || !strings.Contains(errOut, "F12") {
		t.Fatalf("duplicate unpack exit %d (%s), want 4 F12", code, errOut)
	}
	// Packing the same bundle twice is a duplicate too.
	code, _, errOut = runCLI("pack", "-o", filepath.Join(dir, "dup2.tcb"), bundleDir, bundleDir)
	if code != 4 || !strings.Contains(errOut, "F12") {
		t.Fatalf("duplicate pack exit %d (%s), want 4 F12", code, errOut)
	}
}
