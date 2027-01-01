package record

import (
	"bytes"
	"errors"
	"testing"
)

// FuzzRecordParse fuzzes TC1 record parsing and verification. Accepted input
// must re-encode byte-identically; rejected input must carry a format code.
func FuzzRecordParse(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("TC1"))
	f.Add([]byte("TC1\x01\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2<<20 {
			return
		}
		rec, err := Parse(data)
		if err != nil {
			var re *Error
			if !errors.As(err, &re) || re.Code == "" {
				t.Fatalf("parse error is not a coded diagnostic: %v", err)
			}
			// ParseUnverified must not panic on the same input.
			if r2, err2 := ParseUnverified(data); err2 == nil && r2 == nil {
				t.Fatal("ParseUnverified returned nil record and nil error")
			}
			return
		}
		enc, err := rec.Encode()
		if err != nil {
			t.Fatalf("accepted record failed to re-encode: %v", err)
		}
		if !bytes.Equal(enc, data) {
			t.Fatalf("record re-encode differs for accepted input (%d vs %d bytes)", len(data), len(enc))
		}
		if err := rec.Verify(); err != nil {
			t.Fatalf("accepted record failed verify: %v", err)
		}
	})
}
