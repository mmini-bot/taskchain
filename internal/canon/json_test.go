package canon

import (
	"bytes"
	"strings"
	"testing"
)

func TestCanonicalJSONEncode(t *testing.T) {
	v := map[string]any{
		"b": []any{"x\"y\\z\n\r\t", int64(-12), map[string]any{"z": 1, "a": "ok"}},
		"a": 0,
	}
	got, err := EncodeJSON(v)
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"a\":0,\"b\":[\"x\\\"y\\\\z\\u000a\\u000d\\u0009\",-12,{\"a\":\"ok\",\"z\":1}]}\n"
	if string(got) != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	parsed, err := ParseJSON(got)
	if err != nil {
		t.Fatalf("parse canonical: %v", err)
	}
	again, err := EncodeJSON(parsed)
	if err != nil || !bytes.Equal(again, got) {
		t.Fatalf("roundtrip mismatch: %v", err)
	}
}

func TestCanonicalJSONRejectsNonCanonical(t *testing.T) {
	bad := []string{
		"{\"b\":1,\"a\":2}\n",   // keys unsorted
		"{\"a\":1,\"a\":2}\n",   // duplicate key
		"{\"a\":1} \n",          // whitespace
		"{\"a\":null}\n",        // null
		"{\"a\":true}\n",        // boolean
		"{\"a\":1.0}\n",         // non-integer
		"{\"a\":01}\n",          // leading zero
		"{\"a\":-0}\n",          // negative zero
		"{\"a\":\"\\u0041\"}\n", // escaped non-control
		"{\"a\":\"\\u001A\"}\n", // uppercase hex
		"{\"a\":\"\\n\"}\n",     // non-canonical control escape
		"{\"a\":\"x\"}",         // missing final LF
		"{\"a\":\"x\"}\n\n",     // extra LF
		"{\"a\":\"\x01\"}\n",    // unescaped control
		"[1,2,]\n",              // trailing comma
		"\"\xff\"\n",            // invalid UTF-8
	}
	for _, s := range bad {
		if _, err := ParseJSON([]byte(s)); err == nil {
			t.Errorf("ParseJSON accepted non-canonical %q", s)
		}
	}
	// Non-canonical input must also be rejected by ValidateJSON.
	if _, err := ValidateJSON([]byte(strings.TrimSuffix("{\"a\":1}\n", "\n"))); err == nil {
		t.Error("ValidateJSON accepted missing LF")
	}
}

func TestCanonicalJSONRejectsUnsupportedValues(t *testing.T) {
	for _, v := range []any{nil, true, 1.5, map[int]string{1: "x"}} {
		if _, err := EncodeJSON(v); err == nil {
			t.Errorf("EncodeJSON accepted %T", v)
		}
	}
}

func TestCanonicalJSONEmptyCollections(t *testing.T) {
	got, err := EncodeJSON(map[string]any{"a": []any{}, "b": []string{}})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{\"a\":[],\"b\":[]}\n" {
		t.Fatalf("got %q", got)
	}
}
