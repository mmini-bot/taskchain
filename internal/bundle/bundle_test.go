package bundle

import (
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

func testKey(b byte) *keys.Key {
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

func testSalt(b byte) []byte {
	s := make([]byte, 16)
	for i := range s {
		s[i] = b
	}
	return s
}

func makeRefusal(t *testing.T, k *keys.Key, reason []byte) *record.Record {
	t.Helper()
	var zero [32]byte
	var terms [32]byte
	terms[0] = 1
	var offer [32]byte
	offer[0] = 2
	var prev [32]byte
	prev[0] = 3
	h := record.Header{
		V: 1, Type: record.TypeRefusal, Item: "f-vec", Terms: terms,
		Signer: k.Public(), Binding: zero, Prev: [][32]byte{prev},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferDigest: offer,
	}
	h.Binding[0] = 22
	r, err := record.Sign(h, &record.ReasonBody{Salt: testSalt(1), Reason: reason}, k)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadIgnoresOtherFilesAndChecksName(t *testing.T) {
	k := testKey(1)
	rec := makeRefusal(t, k, nil)
	data, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dig := fmt.Sprintf("%x", rec.Digest())
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "records", dig+".tcr"), data)
	writeFile(t, filepath.Join(dir, "records", "receipt.json"), []byte("{}"))
	writeFile(t, filepath.Join(dir, "trust", "issuers.json"), []byte("{}\n"))
	b, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Records) != 1 || len(b.Errors) != 0 {
		t.Fatalf("records=%d errors=%v", len(b.Records), b.Errors)
	}
	if len(b.Ignored) != 2 {
		t.Fatalf("ignored=%v", b.Ignored)
	}
	for _, ig := range b.Ignored {
		if ig.Reason != "ignored/not-record" {
			t.Fatalf("ignored reason %v", ig)
		}
	}
	// Wrong file name is F15.
	dir2 := t.TempDir()
	writeFile(t, filepath.Join(dir2, "records", "0000000000000000000000000000000000000000000000000000000000000000.tcr"), data)
	b2, err := Load(dir2)
	if err != nil {
		t.Fatal(err)
	}
	if len(b2.Errors) != 1 || b2.Errors[0].Code != "F15" {
		t.Fatalf("want F15, got %+v", b2.Errors)
	}
	if len(b2.Records) != 0 {
		t.Fatalf("record should not be clean: %v", b2.Records)
	}
}

func TestLoadFormatErrors(t *testing.T) {
	k := testKey(2)
	rec := makeRefusal(t, k, []byte("why"))
	data, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dig := fmt.Sprintf("%x", rec.Digest())
	cases := []struct {
		name string
		file string
		code string
	}{
		{"magic", "bad.tcr", "F01"},
		{"truncated", dig + ".tcr", "F02"},
		{"trailing", dig + ".tcr", "F04"},
		{"signature", dig + ".tcr", "F14"},
		{"body", dig + ".tcr", "F16"},
		{"version", dig + ".tcr", "F11"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			d := append([]byte(nil), data...)
			switch tc.name {
			case "magic":
				d[0] = 'X'
			case "truncated":
				d = d[:10]
			case "trailing":
				d = append(d, 0)
			case "signature":
				// Flip a signature byte without touching the header.
				hdrLen := int(d[3]) // short header uses one-byte LEB128? compute robustly below
				if d[3]&0x80 != 0 {
					hdrLen = int(d[3]&0x7f) | int(d[4])<<7
				}
				d[3+varintLen(d[3:])+hdrLen] ^= 0xff
			case "body":
				d[len(d)-1] ^= 0xff
			case "version":
				hlen := varintLen(d[3:])
				// Header starts after magic and length; field 1 is tag 1 kind 3
				// len 1 value, so the version value is at header+3.
				d[3+hlen+3] = 2
			}
			writeFile(t, filepath.Join(dir, "records", tc.file), d)
			b, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(b.Errors) != 1 {
				t.Fatalf("errors %+v", b.Errors)
			}
			if b.Errors[0].Code != tc.code {
				t.Fatalf("code %s want %s (%+v)", b.Errors[0].Code, tc.code, b.Errors[0])
			}
		})
	}
}

func varintLen(b []byte) int {
	if b[0]&0x80 == 0 {
		return 1
	}
	if b[1]&0x80 == 0 {
		return 2
	}
	return 3
}

func testRecordForMerge(t *testing.T, body bool) (*record.Record, []byte) {
	t.Helper()
	k := testKey(3)
	h := record.Header{
		V: 1, Type: record.TypeRefusal, Item: "f-vec",
		Signer: k.Public(), Prev: [][32]byte{{1}},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferDigest: [32]byte{2},
	}
	h.Terms[0] = 1
	h.Binding[0] = 22
	r, err := record.Sign(h, &record.ReasonBody{Salt: testSalt(4), Reason: []byte("no")}, k)
	if err != nil {
		t.Fatal(err)
	}
	if body {
		return r, r.Body
	}
	// Header-only copy keeps the same header (and header field 11) with no body.
	hb := r.HeaderBytes()
	// Build a header-only record without using internal fields: reconstruct
	// through Parse of the framed bytes.
	file, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	hlen := varintLen(file[3:])
	hl := len(hb)
	out := make([]byte, 0, 3+3+hl+64+1)
	out = append(out, "TC1"...)
	out = append(out, appendVarint(nil, hl)...)
	out = append(out, hb...)
	out = append(out, file[3+hlen+hl:3+hlen+hl+64]...)
	out = append(out, 0)
	parsed, err := record.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	parsed.Signature = r.Signature
	return parsed, nil
}

func appendVarint(dst []byte, v int) []byte {
	u := uint64(v)
	for {
		b := byte(u & 0x7f)
		u >>= 7
		if u != 0 {
			b |= 0x80
		}
		dst = append(dst, b)
		if u == 0 {
			return dst
		}
	}
}

func entryFor(t *testing.T, r *record.Record, bodyPresent bool) *Entry {
	t.Helper()
	d := r.Digest()
	return &Entry{
		Digest: d, File: "records/" + hex.EncodeToString(d[:]) + ".tcr",
		Record: r, SigValid: true, BodyPresent: bodyPresent, NameOK: true,
	}
}

func TestMergeBodyReplacesHeaderOnly(t *testing.T) {
	rBody, _ := testRecordForMerge(t, true)
	rHead, _ := testRecordForMerge(t, false)
	if rBody.Digest() != rHead.Digest() {
		t.Fatal("digest differs")
	}
	b1 := &Bundle{Records: map[[32]byte]*Entry{rHead.Digest(): entryFor(t, rHead, false)}}
	b1.Candidates = []*Entry{b1.Records[rHead.Digest()]}
	b2 := &Bundle{Records: map[[32]byte]*Entry{rBody.Digest(): entryFor(t, rBody, true)}}
	b2.Candidates = []*Entry{b2.Records[rBody.Digest()]}
	m := Merge(b1, b2)
	e := m.Records[rBody.Digest()]
	if e == nil || !e.BodyPresent || len(e.Record.Body) == 0 {
		t.Fatalf("merged entry lacks body: %+v", e)
	}
	if len(m.Ignored) != 0 || len(m.Errors) != 0 {
		t.Fatalf("unexpected diagnostics: %+v %+v", m.Ignored, m.Errors)
	}
}

func TestMergeCorruptBodyIsDroppedListed(t *testing.T) {
	rBody, _ := testRecordForMerge(t, true)
	// Construct a corrupt-body candidate (header valid, signature valid, body
	// doesn't match header 11): mimic Load's recovered entry.
	rHead, _ := testRecordForMerge(t, false)
	bad := entryFor(t, rHead, false)
	bad.BodyCorrupt = true
	b1 := &Bundle{Records: map[[32]byte]*Entry{}, Candidates: []*Entry{bad}, Errors: []Diagnostic{{Code: "F16", File: bad.File}}}
	m := Merge(b1)
	if len(m.Errors) != 0 {
		t.Fatalf("merge should recover header-only copy: %+v", m.Errors)
	}
	e := m.Records[bad.Digest]
	if e == nil || e.BodyPresent {
		t.Fatalf("want header-only copy, got %+v", e)
	}
	found := false
	for _, ig := range m.Ignored {
		if ig.Reason == "merge/corrupt-body" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing merge/corrupt-body listing: %+v", m.Ignored)
	}
	// With a good body present, the good body wins and the corrupt copy is listed.
	good := entryFor(t, rBody, true)
	b2 := &Bundle{Records: map[[32]byte]*Entry{good.Digest: good}, Candidates: []*Entry{good}}
	m2 := Merge(b1, b2)
	e2 := m2.Records[bad.Digest]
	if e2 == nil || !e2.BodyPresent {
		t.Fatalf("good body should win: %+v", e2)
	}
}

func TestMergeInvalidSignature(t *testing.T) {
	r, _ := testRecordForMerge(t, true)
	good := entryFor(t, r, true)
	bad := entryFor(t, r, true)
	bad.SigValid = false
	bad.SigOffset = 10
	bGood := &Bundle{Records: map[[32]byte]*Entry{good.Digest: good}, Candidates: []*Entry{good}}
	bBad := &Bundle{Records: map[[32]byte]*Entry{}, Candidates: []*Entry{bad}, Errors: []Diagnostic{{Code: "F14", File: bad.File, Offset: 10}}}
	m := Merge(bGood, bBad)
	if len(m.Records) != 1 || len(m.Errors) != 0 {
		t.Fatalf("merge with valid copy: records=%v errors=%v", m.Records, m.Errors)
	}
	hasInvalidCopy := false
	for _, ig := range m.Ignored {
		if ig.Reason == "merge/invalid-copy" {
			hasInvalidCopy = true
		}
	}
	if !hasInvalidCopy {
		t.Fatalf("missing merge/invalid-copy: %+v", m.Ignored)
	}
	// No valid copy: format error F14.
	m2 := Merge(bBad)
	if len(m2.Records) != 0 || len(m2.Errors) != 1 || m2.Errors[0].Code != "F14" {
		t.Fatalf("invalid-only merge errors %+v records %v", m2.Errors, m2.Records)
	}
}

func TestMergeNeverCopiesIgnoredTrust(t *testing.T) {
	b := &Bundle{
		Records: map[[32]byte]*Entry{},
		Ignored: []Ignored{{File: "trust/issuers.json", Reason: "ignored/not-record"}},
	}
	m := Merge(b)
	if len(m.Ignored) != 0 {
		t.Fatalf("merge copied ignored trust rows: %+v", m.Ignored)
	}
}
