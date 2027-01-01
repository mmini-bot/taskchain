package canon

import (
	"encoding/hex"
	"strings"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

func TestVectorD8(t *testing.T) {
	in := mustHex(t, "010815 010812 01080f 01080c 010809 010806 010803 010300")
	if len(in) != 24 {
		t.Fatalf("vector length %d", len(in))
	}
	fields, err := Decode(in)
	if err != nil {
		t.Fatalf("V-D8 decode failed: %v", err)
	}
	if len(fields) != 1 || fields[0].Kind != KindStruct {
		t.Fatalf("unexpected top field: %+v", fields)
	}
	out, err := Encode(fields)
	if err != nil {
		t.Fatalf("re-encode failed: %v", err)
	}
	if string(out) != string(in) {
		t.Fatalf("re-encode differs:\n got %x\nwant %x", out, in)
	}
}

func TestVectorD9(t *testing.T) {
	d8 := mustHex(t, "010815 010812 01080f 01080c 010809 010806 010803 010300")
	in := append(mustHex(t, "010818"), d8...)
	_, err := Decode(in)
	if err == nil {
		t.Fatal("V-D9 decoded successfully, want F13")
	}
	ce, ok := err.(*Error)
	if !ok {
		t.Fatalf("error type %T: %v", err, err)
	}
	if ce.Code != "F13" || ce.Offset != 21 {
		t.Fatalf("got %s at %d, want F13 at 21", ce.Code, ce.Offset)
	}
}

func TestEncodeDecodeFieldKinds(t *testing.T) {
	d := [32]byte{1, 2, 3}
	k := [32]byte{4, 5, 6}
	fields := []Field{
		FAbsent(1),
		FBytes(2, []byte{0, 1, 2}),
		FText(3, "hello ~"),
		FUint(4, 300),
		FDigest(5, d),
		FKey(6, k),
		FEnum(7, 2),
		FList(8, ElemText("b"), ElemText("a")),
		FStruct(9, FUint(1, 0)),
	}
	// List of text is not a schema set here, so canonical decode preserves order.
	enc, err := Encode(fields)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	dec, err := Decode(enc)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(dec) != len(fields) {
		t.Fatalf("field count %d", len(dec))
	}
	if dec[3].Uint != 300 {
		t.Fatalf("uint = %d", dec[3].Uint)
	}
}

func TestMinimalAndOrderingErrors(t *testing.T) {
	// Non-minimal length for bytes: tag 1, kind 1, length 0x80 0x00.
	_, err := Decode([]byte{1, 1, 0x80, 0x00})
	if e, ok := err.(*Error); !ok || e.Code != "F10" {
		t.Fatalf("non-minimal length: got %v, want F10", err)
	}
	// Leading zero uint.
	_, err = Decode([]byte{1, 3, 1, 0})
	if e, ok := err.(*Error); !ok || e.Code != "F10" {
		t.Fatalf("leading zero uint: got %v, want F10", err)
	}
	// Repeated tag.
	_, err = Decode([]byte{1, 0, 0, 1, 0, 0})
	if e, ok := err.(*Error); !ok || e.Code != "F07" {
		t.Fatalf("repeated tag: got %v, want F07", err)
	}
	// Misordered tags.
	_, err = Decode([]byte{2, 0, 0, 1, 0, 0})
	if e, ok := err.(*Error); !ok || e.Code != "F08" {
		t.Fatalf("misordered tags: got %v, want F08", err)
	}
	// Unknown kind.
	_, err = Decode([]byte{1, 9, 0})
	if e, ok := err.(*Error); !ok || e.Code != "F09" {
		t.Fatalf("unknown kind: got %v, want F09", err)
	}
}

func TestSchemaSetOrdering(t *testing.T) {
	specs := []Spec{
		ListSpec(1, "set", false, true, KindText, 0),
	}
	// b then a is disordered.
	bad, err := Encode([]Field{FList(1, ElemText("b"), ElemText("a"))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeWithSchema(bad, specs); err == nil {
		t.Fatal("disordered set accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F12" {
		t.Fatalf("got %v, want F12", err)
	}
	// Duplicate.
	dup, _ := Encode([]Field{FList(1, ElemText("a"), ElemText("a"))})
	if _, err := DecodeWithSchema(dup, specs); err == nil {
		t.Fatal("duplicate set accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F12" {
		t.Fatalf("got %v, want F12", err)
	}
}
