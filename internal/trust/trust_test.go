package trust

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

func tkey(b byte) *keys.Key {
	var seed [32]byte
	for i := range seed {
		seed[i] = b
	}
	k, err := keys.FromSeed(seed[:])
	if err != nil {
		panic(err)
	}
	return k
}

func write(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadTrustFiles(t *testing.T) {
	k := tkey(5)
	keyHex := fmt.Sprintf("%x", k.Public())
	assertion := record.Header{
		V: 1, Type: record.TypeAssertion, Item: "-", Signer: k.Public(),
		Binding: [32]byte{1}, Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		Subject: [32]byte{2}, Principal: "human-1", AssertionKind: 1,
	}
	rec, err := record.Sign(assertion, &record.AssertionBody{
		Salt: make([]byte, 16),
	}, k)
	if err != nil {
		t.Fatal(err)
	}
	recBytes, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	issuers := fmt.Sprintf("{\"issuers\":[{\"key\":\"%s\",\"name\":\"H\"}]}\n", keyHex)
	write(t, root, "issuers.json", []byte(issuers))
	write(t, root, "policies.json", []byte("{\"pins\":[]}\n"))
	write(t, root, "placements.json", []byte("{\"placements\":[{\"clock\":\"c\",\"point\":\"p\",\"record\":\""+keyHex+"\",\"side\":\"before\"}]}\n"))
	write(t, root, "rosters/extract.tcr", []byte("ignored"))
	write(t, root, "assertions/"+fmt.Sprintf("%x", rec.Digest())+".tcr", recBytes)
	tr, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Errors) != 0 {
		t.Fatalf("errors: %+v", tr.Errors)
	}
	if len(tr.Issuers) != 1 || tr.Issuers[0].Key != k.Public() || tr.Issuers[0].Name != "H" {
		t.Fatalf("issuers: %+v", tr.Issuers)
	}
	if len(tr.Placements) != 1 || tr.Placements[0].Side != "before" {
		t.Fatalf("placements: %+v", tr.Placements)
	}
	if len(tr.Assertions) != 1 {
		t.Fatalf("assertions: %d", len(tr.Assertions))
	}
	if len(tr.Ignored) != 1 || tr.Ignored[0].Reason != "ignored/before-m3" {
		t.Fatalf("ignored: %+v", tr.Ignored)
	}
	if len(tr.Files) != 4 {
		t.Fatalf("files: %d", len(tr.Files))
	}
}

func TestLoadTrustMalformedIsF18(t *testing.T) {
	bad := []struct {
		name string
		rel  string
		data string
	}{
		{"noncanonical", "issuers.json", "{\"issuers\":[]}"},
		{"schema", "policies.json", "{\"pins\":{}}\n"},
		{"type", "placements.json", "{\"placements\":[{\"clock\":1,\"point\":\"p\",\"record\":\"x\",\"side\":\"before\"}]}\n"},
		{"unknown-key", "issuers.json", "{\"issuers\":[{\"key\":\"00\",\"name\":\"x\"}]}\n"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, tc.rel, []byte(tc.data))
			tr, err := Load(root)
			if err != nil {
				t.Fatal(err)
			}
			if len(tr.Errors) != 1 || tr.Errors[0].Code != "F18" {
				t.Fatalf("want F18, got %+v", tr.Errors)
			}
		})
	}
	// Malformed .tcr in assertions is also F18.
	root := t.TempDir()
	write(t, root, "assertions/deadbeef.tcr", []byte("not a record"))
	tr, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Errors) != 1 || tr.Errors[0].Code != "F18" {
		t.Fatalf("want F18, got %+v", tr.Errors)
	}
}

func TestLoadMissingDirError(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("missing trust directory must be an I/O error")
	}
	// An existing empty directory is an empty trust set.
	tr, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Errors) != 0 || len(tr.Issuers) != 0 || len(tr.Pins) != 0 || len(tr.Assertions) != 0 || len(tr.Grants) != 0 {
		t.Fatalf("not empty: %+v", tr)
	}
}
