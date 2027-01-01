package record

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/keys"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

func filled(n int, v byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = v
	}
	return b
}

func arr(b []byte) [32]byte {
	var a [32]byte
	copy(a[:], b)
	return a
}

func TestVectorV1Body(t *testing.T) {
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i)
	}
	body, err := encodeBody(TypeRefusal, &ReasonBody{Salt: salt})
	if err != nil {
		t.Fatalf("encode refusal body: %v", err)
	}
	want := "010110000102030405060708090a0b0c0d0e0f020000"
	if got := hex.EncodeToString(body); got != want {
		t.Fatalf("V-1 body:\n got %s\nwant %s", got, want)
	}
	d := BodyDigest(TypeRefusal, body)
	wantDigest := "3d670f6a2cf8dcd049d310248223ae99f092f120f30d6742b926e38cd636ccef"
	if got := hex.EncodeToString(d[:]); got != wantDigest {
		t.Fatalf("V-1 digest:\n got %s\nwant %s", got, wantDigest)
	}
}

func TestVectorV2Record(t *testing.T) {
	seed := mustHex(t, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	wantPub := "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
	key, err := keys.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()
	if got := hex.EncodeToString(pub[:]); got != wantPub {
		t.Fatalf("public key:\n got %s\nwant %s", got, wantPub)
	}
	h := Header{
		V:           1,
		Type:        TypeRefusal,
		Item:        "f-vec",
		Terms:       arr(filled(32, 0x11)),
		Signer:      pub,
		Binding:     arr(filled(32, 0x22)),
		Prev:        [][32]byte{arr(filled(32, 0x33))},
		Roster:      Roster{Kind: 0},
		HLevel:      1,
		BLevel:      1,
		OfferDigest: arr(filled(32, 0x44)),
	}
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i)
	}
	rec, err := Sign(h, &ReasonBody{Salt: salt}, key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	hb := rec.HeaderBytes()
	if len(hb) != 259 {
		t.Fatalf("header length %d, want 259\n%s", len(hb), hex.EncodeToString(hb))
	}
	wantBodyDigest := "3d670f6a2cf8dcd049d310248223ae99f092f120f30d6742b926e38cd636ccef"
	if got := hex.EncodeToString(rec.Header.Body[:]); got != wantBodyDigest {
		t.Fatalf("header body digest:\n got %s\nwant %s", got, wantBodyDigest)
	}
	wantDigest := "0418bc16a77b23239476f9806fee494b3c62bd82cc734d19f264b22105dc1415"
	if got := hex.EncodeToString(rec.digest[:]); got != wantDigest {
		t.Fatalf("record digest:\n got %s\nwant %s", got, wantDigest)
	}
	wantSig := "4eeef276bd2197ab8916286811d02a82572b9db213a06b0316d838ede3d0c5c51133616f841886b6f279846462b1adb80c6b76ac366f03be94c494f30a9f6608"
	if got := hex.EncodeToString(rec.Signature[:]); got != wantSig {
		t.Fatalf("signature:\n got %s\nwant %s", got, wantSig)
	}
	file, err := rec.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	wantFileHex := "544331" + "8302" + hex.EncodeToString(hb) + wantSig + "16" + "010110000102030405060708090a0b0c0d0e0f020000"
	if got := hex.EncodeToString(file); got != wantFileHex {
		t.Fatalf("file bytes differ:\n got %s\nwant %s", got, wantFileHex)
	}
	// Parse and verify the file.
	parsed, err := Verify(file)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if parsed.Header.Item != "f-vec" || parsed.Header.Type != TypeRefusal {
		t.Fatalf("parsed header mismatch: %+v", parsed.Header)
	}
	rb, ok := parsed.Payload.(*ReasonBody)
	if !ok {
		t.Fatalf("payload type %T", parsed.Payload)
	}
	if len(rb.Salt) != 16 || rb.Salt[0] != 0 || rb.Salt[15] != 0x0f || rb.Reason != nil {
		t.Fatalf("parsed body mismatch: %+v", rb)
	}
	// Corrupting the signature gives F14.
	bad := append([]byte(nil), file...)
	bad[3+2+259] ^= 0x01
	_, err = Verify(bad)
	if re, ok := err.(*Error); !ok || re.Code != "F14" {
		t.Fatalf("bad signature: got %v, want F14", err)
	}
	// Body digest mismatch gives F16.
	bad2 := append([]byte(nil), file...)
	bad2[len(bad2)-1] = 0x01
	_, err = Parse(bad2)
	if re, ok := err.(*Error); !ok || re.Code != "F16" {
		t.Fatalf("bad body: got %v, want F16", err)
	}
}

func TestRosterEncodingV2Bytes(t *testing.T) {
	// The empty roster encoding used by V-2 must match the document exactly.
	enc, err := canon.Encode([]canon.Field{canon.FStruct(8, rosterFields(Roster{Kind: 0})...)})
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(enc); got != "08081301060100020000030000040000050000060000" {
		t.Fatalf("roster field encoding:\n got %s", got)
	}
}

func TestOriginTermsRoundTrip(t *testing.T) {
	terms := Terms{
		Identifier: "id-1",
		Salt:       filled(16, 1),
		Outcome:    []byte("out"),
		Stages: []Stage{{
			Role: "analyst",
			Conditions: []StageCondition{{
				Name: "decl", Need: 1, Value: []byte{7},
			}},
			Floor: 1,
		}},
		Owner:            Owner{Kind: 1},
		ChangePermission: 0,
		Grade:            "G1",
		Reassignment:     0,
		Dangerous:        Dangerous{Categories: []string{"z", "a"}},
		Policies:         []Policy{{ID: "p", Version: 1, Digest: arr(filled(32, 9))}},
		Dispute:          "none",
	}
	tb, err := EncodeTerms(terms)
	if err != nil {
		t.Fatalf("encode terms: %v", err)
	}
	got, err := ParseTerms(tb)
	if err != nil {
		t.Fatalf("parse terms: %v", err)
	}
	if got.Identifier != terms.Identifier || len(got.Stages) != 1 || got.Stages[0].Role != "analyst" {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	td := TermsDigest(tb)
	if td == ([32]byte{}) {
		t.Fatal("zero terms digest")
	}

	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()
	h := Header{
		V:       1,
		Type:    TypeOrigin,
		Item:    "item-1",
		Terms:   td,
		Signer:  pub,
		Binding: arr(filled(32, 5)),
		Roster:  Roster{Kind: 0},
		HLevel:  1,
		BLevel:  1,
	}
	rec, err := Sign(h, &OriginBody{Salt: filled(16, 2), Terms: terms}, key)
	if err != nil {
		t.Fatalf("sign origin: %v", err)
	}
	file, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Verify(file)
	if err != nil {
		t.Fatalf("verify origin: %v", err)
	}
	ob, ok := parsed.Payload.(*OriginBody)
	if !ok || ob.Terms.Identifier != "id-1" {
		t.Fatalf("origin payload: %#v", parsed.Payload)
	}
	if !bytes.Equal(ob.Salt, filled(16, 2)) {
		t.Fatal("salt mismatch")
	}
}

func TestBodyWithheld(t *testing.T) {
	key, _ := keys.Generate()
	h := Header{
		V:           1,
		Type:        TypeRefusal,
		Item:        "x",
		Terms:       arr(filled(32, 1)),
		Signer:      key.Public(),
		Binding:     arr(filled(32, 2)),
		Prev:        [][32]byte{arr(filled(32, 3))},
		Roster:      Roster{Kind: 0},
		HLevel:      1,
		BLevel:      1,
		Body:        arr(filled(32, 4)),
		OfferDigest: arr(filled(32, 5)),
	}
	rec, err := Sign(h, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	file, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Verify(file)
	if err != nil {
		t.Fatalf("verify withheld: %v", err)
	}
	if parsed.Payload != nil || len(parsed.Body) != 0 {
		t.Fatal("withheld body should have no payload")
	}
}
