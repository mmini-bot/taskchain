package record

import (
	"strings"
	"testing"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/keys"
)

func d32(v byte) [32]byte { return arr(filled(32, v)) }

func rawHeaderBytes(t *testing.T, fields []canon.Field) []byte {
	t.Helper()
	enc, err := canon.Encode(fields)
	if err != nil {
		t.Fatalf("encode header fields: %v", err)
	}
	return enc
}

func baseHeader(pub [32]byte, typ Type) Header {
	return Header{
		V: 1, Type: typ, Item: "item-1", Terms: d32(1), Signer: pub,
		Binding: d32(2), Prev: [][32]byte{d32(3)}, Roster: Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
	}
}

func TestHeaderSemanticRosterSubfields(t *testing.T) {
	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	// Kind 1 (org) requires all subfields 2..6; make issuer absent.
	h := baseHeader(key.Public(), TypeRefusal)
	h.OfferDigest = d32(4)
	fs, err := headerFields(h)
	if err != nil {
		t.Fatal(err)
	}
	roster := rosterFields(Roster{Kind: 1, Issuer: d32(9), ID: "r", Version: 1, Digest: d32(8), Entry: "e"})
	roster[1] = canon.FAbsent(2)
	fs[7].Fields = roster
	raw := rawHeaderBytes(t, fs)
	if _, err := parseHeaderBytes(raw); err == nil {
		t.Fatal("missing org roster issuer accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F09" {
		t.Fatalf("got %v, want F09", err)
	}
	// Kind 2 (task) must not carry issuer; add it.
	fs, err = headerFields(h)
	if err != nil {
		t.Fatal(err)
	}
	roster = rosterFields(Roster{Kind: 2, ID: "r", Version: 1, Digest: d32(8), Entry: "e"})
	roster[1] = canon.FKey(2, d32(9))
	fs[7].Fields = roster
	raw = rawHeaderBytes(t, fs)
	if _, err := parseHeaderBytes(raw); err == nil {
		t.Fatal("task roster with issuer accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F09" {
		t.Fatalf("got %v, want F09", err)
	}
	// Kind 0 (none) must not carry any subfield; add ID.
	fs, err = headerFields(h)
	if err != nil {
		t.Fatal(err)
	}
	roster = rosterFields(Roster{Kind: 0})
	roster[2] = canon.FText(3, "r")
	fs[7].Fields = roster
	raw = rawHeaderBytes(t, fs)
	if _, err := parseHeaderBytes(raw); err == nil {
		t.Fatal("no-roster with id accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F09" {
		t.Fatalf("got %v, want F09", err)
	}
}

func TestHeaderSemanticItemAndOfferPointAndClosureBasis(t *testing.T) {
	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()

	// Invalid header item syntax.
	h := baseHeader(pub, TypeRefusal)
	h.Item = "bad item!"
	h.OfferDigest = d32(4)
	fs, err := headerFields(h)
	if err != nil {
		t.Fatal(err)
	}
	raw := rawHeaderBytes(t, fs)
	if _, err := parseHeaderBytes(raw); err == nil {
		t.Fatal("invalid header item accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F11" || !strings.Contains(e.Msg, "item") {
		t.Fatalf("got %v, want F11 item", err)
	}

	// Offer return requires point.
	oh := baseHeader(pub, TypeOffer)
	oh.OfferKind = 2
	oh.OfferBasis = d32(4)
	oh.OfferPrior = d32(5)
	oh.OfferReceiver = d32(6)
	fs, err = headerFields(oh)
	if err != nil {
		t.Fatal(err)
	}
	raw = rawHeaderBytes(t, fs)
	if _, err := parseHeaderBytes(raw); err == nil {
		t.Fatal("return offer without point accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F09" || !strings.Contains(e.Msg, "point") {
		t.Fatalf("got %v, want F09 point", err)
	}

	// Closure basis is required and retained.
	ch := baseHeader(pub, TypeClosure)
	ch.Outcome = 1
	ch.Basis = d32(7)
	fs, err = headerFields(ch)
	if err != nil {
		t.Fatal(err)
	}
	raw = rawHeaderBytes(t, fs)
	parsed, err := parseHeaderBytes(raw)
	if err != nil {
		t.Fatalf("valid closure header rejected: %v", err)
	}
	if parsed.Basis != d32(7) || parsed.Outcome != 1 {
		t.Fatalf("closure fields lost: %+v", parsed)
	}
	// Remove field 17 (basis).
	var trimmed []canon.Field
	for _, f := range fs {
		if f.Tag != 17 {
			trimmed = append(trimmed, f)
		}
	}
	raw = rawHeaderBytes(t, trimmed)
	if _, err := parseHeaderBytes(raw); err == nil {
		t.Fatal("closure without basis accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F06" || !strings.Contains(e.Msg, "missing tag 17") {
		t.Fatalf("got %v, want F06 missing tag 17", err)
	}
}

func minOfferTerms() *OfferTerms {
	return &OfferTerms{
		Salt: filled(16, 3), Task: []byte("t"), Outcome: []byte("o"), Role: "analyst",
		Declarations: Declarations{},
		Limits: Limits{
			Effort: Effort{Amount: 1, Unit: 1, IncludesChecking: 0},
			Time:   TimeLimit{Kind: 1, Value: "event"},
			Loss:   []byte("loss"),
		},
		Exposed: []Exposed{}, End: "end", Dispute: "none", Retention: "ret",
	}
}

func TestOfferTermsSemanticsWithAndWithoutRoster(t *testing.T) {
	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()

	// No roster: offer-terms required.
	oh := baseHeader(pub, TypeOffer)
	oh.OfferKind = 1
	oh.OfferBasis = d32(4)
	oh.OfferPrior = d32(5)
	oh.OfferReceiver = d32(6)
	rec, err := Sign(oh, &OfferBody{Salt: filled(16, 1), Stage: 0, Role: "analyst"}, key)
	if err != nil {
		t.Fatal(err)
	}
	file, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(file); err == nil {
		t.Fatal("offer without offer-terms and no roster accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F09" || !strings.Contains(e.Msg, "offer-terms required") {
		t.Fatalf("got %v, want F09 offer-terms required", err)
	}

	// With roster: offer-terms must be absent.
	rh := baseHeader(pub, TypeOffer)
	rh.OfferKind = 1
	rh.OfferBasis = d32(4)
	rh.OfferPrior = d32(5)
	rh.OfferReceiver = d32(6)
	rh.Roster = Roster{Kind: 1, Issuer: d32(9), ID: "r", Version: 1, Digest: d32(8), Entry: "e"}
	rec, err = Sign(rh, &OfferBody{Salt: filled(16, 1), Stage: 0, Role: "analyst", OfferTerms: minOfferTerms()}, key)
	if err != nil {
		t.Fatal(err)
	}
	file, err = rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(file); err == nil {
		t.Fatal("offer with roster and offer-terms accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F09" || !strings.Contains(e.Msg, "offer-terms must be absent") {
		t.Fatalf("got %v, want F09 offer-terms must be absent", err)
	}
}

func TestF14BeforeBodyErrorsAndHeaderBeforeFraming(t *testing.T) {
	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()
	h := baseHeader(pub, TypeOffer)
	h.OfferKind = 1
	h.OfferBasis = d32(4)
	h.OfferPrior = d32(5)
	h.OfferReceiver = d32(6)
	// Deliberately invalid body (no offer-terms) to get a body F09.
	rec, err := Sign(h, &OfferBody{Salt: filled(16, 1), Stage: 0, Role: "analyst"}, key)
	if err != nil {
		t.Fatal(err)
	}
	file, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	hb := rec.HeaderBytes()
	hlenLen := 1
	if len(hb) >= 128 {
		hlenLen = 2
	}
	sigStart := 3 + hlenLen + len(hb)
	bad := append([]byte(nil), file...)
	bad[sigStart] ^= 0xff
	if _, err := Parse(bad); err == nil {
		t.Fatal("bad signature + bad body accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F14" || e.Offset != sigStart {
		t.Fatalf("got %v, want F14 at %d", err, sigStart)
	}

	// Header error precedes a later framing error (missing signature).
	bad2 := append([]byte(nil), file[:3+hlenLen+len(hb)]...)
	bad2[3+hlenLen+3] = 2 // version out of range (field 1 value)
	if _, err := Parse(bad2); err == nil {
		t.Fatal("invalid header with truncated signature accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F11" || !strings.Contains(e.Msg, "out of range") {
		t.Fatalf("got %v, want header F11 before F03", err)
	}
}

func TestGrantItemSyntaxAndEnvelopeKeys(t *testing.T) {
	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()

	gh := baseHeader(pub, TypeGrant)
	gh.Grantee = d32(4)
	gh.GrantCount = 3
	gh.Revocation = 1
	rec, err := Sign(gh, &GrantBody{
		Salt:  filled(16, 1),
		Scope: Scope{Item: "bad item!", Terms: d32(1)},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	file, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(file); err == nil {
		t.Fatal("invalid grant scope item accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F11" || !strings.Contains(e.Msg, "grant scope") {
		t.Fatalf("got %v, want F11 grant scope item", err)
	}

	gh2 := baseHeader(pub, TypeGrant)
	gh2.Grantee = d32(4)
	gh2.GrantCount = 1
	gh2.Revocation = 1
	rec, err = Sign(gh2, &GrantBody{
		Salt:   filled(16, 1),
		Scope:  Scope{Item: "item-1", Terms: d32(1)},
		Target: &Target{Item: "bad item!", Terms: d32(1), Act: 1, Key: d32(5)},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	file, err = rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(file); err == nil {
		t.Fatal("invalid grant target item accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F11" || !strings.Contains(e.Msg, "grant target") {
		t.Fatalf("got %v, want F11 grant target item", err)
	}

	// Terms envelope disclosure keys are always empty; encoder normalizes.
	terms := Terms{
		Identifier: "id", Salt: filled(16, 2), Outcome: []byte("o"),
		Stages: []Stage{{Role: "analyst", Conditions: []StageCondition{}, Floor: 1}},
		Owner:  Owner{Kind: 1}, ChangePermission: 0, Grade: "G1",
		Reassignment: 0, Dangerous: Dangerous{Categories: []string{"none"}},
		Envelope: &Envelope{
			Declarations: Declarations{},
			Limits: Limits{
				Effort: Effort{Amount: 1, Unit: 1},
				Time:   TimeLimit{Kind: 1, Value: "event"},
				Disclosure: []Disclosure{{
					Material: d32(5), Level: 1, Keys: [][32]byte{d32(6)},
				}},
				Loss: []byte("loss"),
			},
		},
		Dispute: "none",
	}
	tb, err := EncodeTerms(terms)
	if err != nil {
		t.Fatalf("encode terms: %v", err)
	}
	got, err := ParseTerms(tb)
	if err != nil {
		t.Fatalf("parse terms: %v", err)
	}
	if got.Envelope == nil || len(got.Envelope.Limits.Disclosure) != 1 || len(got.Envelope.Limits.Disclosure[0].Keys) != 0 {
		t.Fatalf("terms envelope keys not empty: %+v", got.Envelope)
	}
	// Hand-build a terms encoding with a non-empty keys list; ParseTerms rejects.
	fields, err := canon.Decode(tb)
	if err != nil {
		t.Fatal(err)
	}
	envFields := findField(fields, 13).Fields
	limFields := findField(envFields, 2).Fields
	discField := findField(limFields, 3)
	if len(discField.Elems) != 1 {
		t.Fatalf("unexpected disclosure list %+v", discField.Elems)
	}
	entFields := discField.Elems[0].Fields
	for i := range entFields {
		if entFields[i].Tag == 3 {
			entFields[i].Elems = []canon.Field{canon.ElemKey(d32(9))}
		}
	}
	badTerms, err := canon.Encode(fields)
	if err != nil {
		t.Fatalf("encode nonconforming terms: %v", err)
	}
	if _, err := ParseTerms(badTerms); err == nil {
		t.Fatal("nonempty terms-envelope disclosure keys accepted")
	} else if e, ok := err.(*canon.Error); !ok || e.Code != "F11" {
		t.Fatalf("got %v, want F11", err)
	}

	// Offer-terms limits still allow disclosure keys.
	ot := *minOfferTerms()
	ot.Limits.Disclosure = []Disclosure{{Material: d32(5), Level: 1, Keys: [][32]byte{d32(6)}}}
	ob, err := EncodeOfferTerms(ot)
	if err != nil {
		t.Fatalf("encode offer-terms: %v", err)
	}
	pot, err := ParseOfferTerms(ob)
	if err != nil {
		t.Fatalf("parse offer-terms: %v", err)
	}
	if len(pot.Limits.Disclosure) != 1 || len(pot.Limits.Disclosure[0].Keys) != 1 {
		t.Fatalf("offer-terms keys lost: %+v", pot.Limits.Disclosure)
	}
}

func TestRosterHeaderAndAnchoredSemantics(t *testing.T) {
	key, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub := key.Public()
	// Roster issuer must equal the signer.
	h := Header{
		V: 1, Type: TypeRoster, Item: "-", Signer: pub, Binding: d32(2),
		Roster: Roster{Kind: 1, Issuer: d32(9), ID: "r", Version: 1, Digest: d32(8), Entry: "e"},
		HLevel: 1, BLevel: 1, Subject: d32(1), Principal: "p", AssertionKind: 1,
	}
	if _, err := Sign(h, &RosterBody{Salt: filled(16, 1), Grade: 3}, key); err == nil {
		t.Fatal("roster issuer differing from signer accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F11" || !strings.Contains(e.Msg, "issuer") {
		t.Fatalf("got %v, want F11 issuer", err)
	}
	// Roster must cite a kind 1 roster.
	h2 := h
	h2.Roster = Roster{Kind: 0}
	if _, err := Sign(h2, &RosterBody{Salt: filled(16, 1), Grade: 3}, key); err == nil {
		t.Fatal("roster record with kind 0 accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F11" || !strings.Contains(e.Msg, "org roster") {
		t.Fatalf("got %v, want F11 org roster", err)
	}
	// ok header
	okH := Header{
		V: 1, Type: TypeRoster, Item: "-", Signer: pub, Binding: d32(2),
		Roster: Roster{Kind: 1, Issuer: pub, ID: "r", Version: 1, Digest: d32(8), Entry: "e"},
		HLevel: 1, BLevel: 1, Subject: d32(1), Principal: "p", AssertionKind: 1,
	}
	// anchored only with grade 2.
	anchored := byte(1)
	rec, err := Sign(okH, &RosterBody{Salt: filled(16, 1), Grade: 3, Anchored: &anchored}, key)
	if err != nil {
		t.Fatal(err)
	}
	file, err := rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(file); err == nil {
		t.Fatal("anchored with grade 3 accepted")
	} else if e, ok := err.(*Error); !ok || e.Code != "F09" || !strings.Contains(e.Msg, "anchored") {
		t.Fatalf("got %v, want F09 anchored", err)
	}
	// Duplicate role names are allowed at the format layer (they fail
	// authentication in the checker, A1); distinct elements are required.
	rec, err = Sign(okH, &RosterBody{
		Salt: filled(16, 1), Grade: 2, Anchored: &anchored,
		Roles: []RosterRole{
			{Role: "analyst", Level: 1, Conditions: []RosterCondition{{Name: "c1", Need: 2, Value: []byte("a")}}},
			{Role: "analyst", Level: 2, Conditions: []RosterCondition{{Name: "c1", Need: 2, Value: []byte("b")}}},
		},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	file, err = rec.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(file); err != nil {
		t.Fatalf("duplicate role names should parse: %v", err)
	}
}
