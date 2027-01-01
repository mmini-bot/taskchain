package canon

import (
	"bytes"
	"errors"
	"testing"
)

// FuzzCanonDecode fuzzes the schema-free TC1 value decoder. Accepted input
// must re-encode byte-identically; rejected input must be a format diagnostic.
func FuzzCanonDecode(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x01, 0x03, 0x00})
	f.Add([]byte{0x01, 0x08, 0x15, 0x01, 0x08, 0x12, 0x01, 0x08, 0x0f, 0x01, 0x08, 0x0c, 0x01, 0x08, 0x09, 0x01, 0x08, 0x06, 0x01, 0x08, 0x03, 0x01, 0x03, 0x00})
	f.Add([]byte{0x01, 0x02, 0x02, 'h', 'i'})
	f.Add([]byte{0x01, 0x01, 0x03, 0x61, 0x62, 0x63})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		fields, err := Decode(data)
		if err != nil {
			var ce *Error
			if !errors.As(err, &ce) || ce.Code == "" {
				t.Fatalf("decode error is not a coded diagnostic: %v", err)
			}
			return
		}
		enc, err := Encode(fields)
		if err != nil {
			t.Fatalf("accepted input failed to re-encode: %v", err)
		}
		if !bytes.Equal(enc, data) {
			t.Fatalf("canonical re-encode differs for accepted input %x: got %x", data, enc)
		}
		fields2, err := Decode(enc)
		if err != nil {
			t.Fatalf("re-encoded input failed to decode: %v", err)
		}
		enc2, err := Encode(fields2)
		if err != nil || !bytes.Equal(enc2, enc) {
			t.Fatalf("re-encode is not stable: %v", err)
		}
	})
}

// FuzzCanonJSON fuzzes canonical JSON parsing. Accepted input re-encodes
// byte-identically to the same canonical bytes.
func FuzzCanonJSON(f *testing.F) {
	f.Add([]byte(`{}` + "\n"))
	f.Add([]byte(`{"b":[1,2],"a":"x"}` + "\n"))
	f.Add([]byte(`null` + "\n"))
	f.Add([]byte("{\n}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		v, err := ParseJSON(data)
		if err != nil {
			return
		}
		enc, err := EncodeJSON(v)
		if err != nil {
			t.Fatalf("accepted JSON failed to re-encode: %v", err)
		}
		if !bytes.Equal(enc, data) {
			t.Fatalf("canonical JSON re-encode differs: got %q want %q", enc, data)
		}
		if _, err := ParseJSON(enc); err != nil {
			t.Fatalf("re-encoded JSON failed to parse: %v", err)
		}
	})
}
