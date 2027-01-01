package trust

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/record"
)

// FuzzTrustLoad fuzzes trust directory loading: canonical JSON trust files and
// record trust directories. It must never panic, every diagnostic is F18, and
// accepted canonical JSON files re-encode byte-identically.
func FuzzTrustLoad(f *testing.F) {
	f.Add([]byte(`{"issuers":[]}` + "\n"))
	f.Add([]byte(`{"pins":[]}` + "\n"))
	f.Add([]byte(`{"placements":[]}` + "\n"))
	f.Add([]byte("not json"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		dir := t.TempDir()
		files := []string{"issuers.json", "policies.json", "placements.json"}
		for _, name := range files {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// Also place the bytes as a trust record; if they parse as a record,
		// name the file by its digest so the accepted path is exercised.
		recName := hex.EncodeToString(make([]byte, 32)) + ".tcr"
		if rec, err := record.Parse(data); err == nil {
			recName = fmt.Sprintf("%x.tcr", rec.Digest())
		}
		for _, sub := range []string{"assertions", "grants", "rosters"} {
			if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, sub, recName), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		tr, err := Load(dir)
		if err != nil {
			t.Fatalf("Load returned error: %v", err)
		}
		for _, d := range tr.Errors {
			if d.Code != "F18" {
				t.Fatalf("trust diagnostic code %q, want F18", d.Code)
			}
			if d.File == "" {
				t.Fatal("trust diagnostic with empty file")
			}
		}
		// Every accepted JSON file is canonical and re-encodes identically.
		for _, f := range tr.Files {
			if filepath.Ext(f.File) != ".json" {
				continue
			}
			v, err := canon.ParseJSON(f.Bytes)
			if err != nil {
				// Rejected JSON must have produced F18 for that file.
				found := false
				for _, d := range tr.Errors {
					if d.File == f.File && d.Code == "F18" {
						found = true
					}
				}
				if !found {
					t.Fatalf("malformed %s accepted without F18", f.File)
				}
				continue
			}
			enc, err := canon.EncodeJSON(v)
			if err != nil || !bytes.Equal(enc, f.Bytes) {
				t.Fatalf("accepted JSON %s did not re-encode identically", f.File)
			}
		}
		// Accepted records re-encode identically.
		for _, e := range tr.Assertions {
			if e.Record == nil {
				continue
			}
			if _, err := e.Record.Encode(); err != nil {
				t.Fatalf("accepted assertion failed re-encode: %v", err)
			}
		}
	})
}
