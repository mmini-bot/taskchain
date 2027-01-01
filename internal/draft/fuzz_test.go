package draft

import (
	"bytes"
	"errors"
	"testing"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

func testKey(t *testing.T) *keys.Key {
	t.Helper()
	var seed [32]byte
	for i := range seed {
		seed[i] = 7
	}
	k, err := keys.FromSeed(seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// FuzzDraftParseRecord fuzzes full record draft parsing. Accepted input is
// canonical JSON and signs to a record that parses and re-encodes identically;
// rejected input carries a diagnostic code.
func FuzzDraftParseRecord(f *testing.F) {
	f.Add([]byte(`{}` + "\n"))
	f.Add([]byte("not json"))
	f.Add([]byte(`{"type":"report","item":"i","terms":"` + zeros64 + `","binding":"` + zeros64 + `","hlevel":1,"blevel":1,"point":"completion","basis":"` + zeros64 + `","body":{}}` + "\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		d, err := ParseRecord(data)
		if err != nil {
			var re *record.Error
			if !errors.As(err, &re) || re.Code == "" {
				t.Fatalf("draft error is not a coded diagnostic: %v", err)
			}
			return
		}
		if d == nil {
			t.Fatal("accepted draft returned nil")
		}
		v, err := canon.ParseJSON(data)
		if err != nil {
			t.Fatalf("accepted draft is not canonical JSON: %v", err)
		}
		enc, err := canon.EncodeJSON(v)
		if err != nil || !bytes.Equal(enc, data) {
			t.Fatalf("accepted draft does not re-encode identically")
		}
		// A draft that parses must sign to a valid, stable record.
		if _, recBytes, err := d.Sign(testKey(t)); err == nil {
			rec, err := record.Parse(recBytes)
			if err != nil {
				t.Fatalf("signed draft record failed parse: %v", err)
			}
			enc2, err := rec.Encode()
			if err != nil || !bytes.Equal(enc2, recBytes) {
				t.Fatalf("signed draft record re-encode differs: %v", err)
			}
		} else {
			var re *record.Error
			if !errors.As(err, &re) || re.Code == "" {
				t.Fatalf("sign error is not a coded diagnostic: %v", err)
			}
		}
	})
}

// FuzzDraftParseFacts fuzzes binding facts draft parsing.
func FuzzDraftParseFacts(f *testing.F) {
	f.Add([]byte(`{}` + "\n"))
	f.Add([]byte("not json"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		fd, err := ParseFacts(data)
		if err != nil {
			var re *record.Error
			if !errors.As(err, &re) || re.Code == "" {
				t.Fatalf("facts error is not a coded diagnostic: %v", err)
			}
			return
		}
		if fd == nil {
			t.Fatal("accepted facts draft returned nil")
		}
		v, err := canon.ParseJSON(data)
		if err != nil {
			t.Fatalf("accepted facts draft is not canonical JSON: %v", err)
		}
		enc, err := canon.EncodeJSON(v)
		if err != nil || !bytes.Equal(enc, data) {
			t.Fatalf("accepted facts draft does not re-encode identically")
		}
	})
}

// FuzzDraftParseRosterJSON fuzzes roster header descriptor JSON parsing.
func FuzzDraftParseRosterJSON(f *testing.F) {
	f.Add([]byte(`{"kind":0}` + "\n"))
	f.Add([]byte("not json"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		r, err := ParseRosterJSON(data)
		if err != nil {
			var re *record.Error
			if !errors.As(err, &re) || re.Code == "" {
				t.Fatalf("roster error is not a coded diagnostic: %v", err)
			}
			return
		}
		if r.Kind > 2 {
			t.Fatalf("accepted roster with kind %d", r.Kind)
		}
		if _, err := canon.ParseJSON(data); err != nil {
			t.Fatalf("accepted roster JSON is not canonical: %v", err)
		}
	})
}

const zeros64 = "0000000000000000000000000000000000000000000000000000000000000000"
