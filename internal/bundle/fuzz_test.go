package bundle

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/taskchain/internal/record"
)

// FuzzBundleLoad fuzzes bundle directory loading. Load must never panic, every
// diagnostic must carry a format code, and accepted records must re-encode
// byte-identically to the file bytes.
func FuzzBundleLoad(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("TC1"))
	f.Add([]byte("hello"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		dir := t.TempDir()
		recDir := filepath.Join(dir, "records")
		if err := os.MkdirAll(recDir, 0o700); err != nil {
			t.Fatal(err)
		}
		name := hex.EncodeToString(make([]byte, 32)) + ".tcr"
		if rec, err := record.ParseUnverified(data); err == nil {
			name = fmt.Sprintf("%x.tcr", rec.Digest())
		}
		if err := os.WriteFile(filepath.Join(recDir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
		// Another non-record file is ignored and listed.
		if err := os.WriteFile(filepath.Join(dir, "README"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		b, err := Load(dir)
		if err != nil {
			t.Fatalf("Load returned error: %v", err)
		}
		for _, d := range b.Errors {
			if len(d.Code) == 0 || d.Code[0] != 'F' {
				t.Fatalf("bundle diagnostic code %q is not a format code", d.Code)
			}
			if d.File == "" {
				t.Fatal("bundle diagnostic with empty file")
			}
		}
		for _, ig := range b.Ignored {
			if ig.File == "" || ig.Reason == "" {
				t.Fatalf("ignored row missing file/reason: %+v", ig)
			}
		}
		for _, e := range b.Records {
			enc, err := e.Record.Encode()
			if err != nil {
				t.Fatalf("accepted record failed re-encode: %v", err)
			}
			if e.NameOK && e.BodyPresent && !bytes.Equal(enc, data) {
				t.Fatalf("record re-encode differs for accepted bundle input")
			}
		}
	})
}
