package check

import (
	"bytes"
	"testing"

	"github.com/mmini-bot/taskchain/internal/canon"
)

// FuzzPeerReport fuzzes parsing of peer comparison reports supplied with -c.
// It must never panic; accepted input is canonical JSON and re-encodes to the
// same bytes; rejected input returns an error rather than crashing.
func FuzzPeerReport(f *testing.F) {
	f.Add([]byte("{}" + "\n"))
	f.Add([]byte("not json"))
	f.Add([]byte(`{"v":1}` + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		pr, err := parsePeerReport(1, data)
		if err != nil {
			return
		}
		if pr == nil {
			t.Fatal("accepted report returned nil")
		}
		v, err := canon.ParseJSON(data)
		if err != nil {
			t.Fatalf("accepted report is not canonical JSON: %v", err)
		}
		enc, err := canon.EncodeJSON(v)
		if err != nil || !bytes.Equal(enc, data) {
			t.Fatalf("accepted report does not re-encode identically")
		}
	})
}
