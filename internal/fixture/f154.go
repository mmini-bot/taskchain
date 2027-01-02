package fixture

import (
	"encoding/hex"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

// v54Base holds the shared tc1 prefix of V54: r0 origin by H (terms naming
// S1 as owner), r1 offer H->A, r3 A's acceptance, on the fleet organisation
// roster with entries A, B, C, D, H, I and S1.
type v54Base struct {
	h, a, s1, bb, c, i, d *keys.Key
	coord                 *keys.Key
	bCoord                *record.Record
	bH, bA                *record.Record
	origin                *record.Record
	offer1                *record.Record
	acc3                  *record.Record
	tcfg                  trustConfig
}

func buildV54Base(b *Builder, item string) *v54Base {
	f := &v54Base{
		h: b.Key("H"), a: b.Key("A"), s1: b.Key("S1"), bb: b.Key("B"),
		c: b.Key("C"), i: b.Key("I"), d: b.Key("D"), coord: b.Key("coordinator"),
	}
	unknownFacts := make([]record.Fact, 6)
	for i := range unknownFacts {
		unknownFacts[i] = record.Fact{Mark: 3}
	}
	f.bCoord = b.bindingFacts(f.coord, "b_C", "coordinator", record.Roster{Kind: 0}, unknownFacts)
	coordPub := f.coord.Public()

	mkEntry := func(label, entryName, principal string, subj [32]byte, kind byte, node string, nodeSet bool, role string, digest [32]byte) *record.Record {
		hdr := record.Header{
			V: 1, Type: record.TypeRoster, Item: "-", Signer: coordPub,
			Binding: f.bCoord.Digest(),
			Roster: record.Roster{
				Kind: 1, Issuer: coordPub, ID: "fleet", Version: 1,
				Digest: digest, Entry: entryName,
			},
			HLevel: 1, BLevel: 1,
			Subject: subj, Principal: principal, AssertionKind: kind,
			Node: node, NodeSet: nodeSet,
		}
		body := &record.RosterBody{
			Salt:  b.Salt(label, "body"),
			Grade: 3,
			Roles: []record.RosterRole{{
				Role:       role,
				Level:      1,
				Conditions: []record.RosterCondition{{Name: "c1", Need: 2, Value: []byte("v1")}},
			}},
		}
		return sign(f.coord, hdr, body)
	}

	var zero [32]byte
	type entrySpec struct {
		label, name, principal, node, role string
		subj                               [32]byte
		kind                               byte
		nodeSet                            bool
	}
	specs := []entrySpec{
		{"E_H", "H", "H", "", "owner", f.h.Public(), 1, false},
		{"E_S1", "S1", "S1", "", "owner", f.s1.Public(), 1, false},
		{"E_A", "A", "node1/A", "node1", "analyst", f.a.Public(), 2, true},
		{"E_B", "B", "node1/B", "node1", "reviewer", f.bb.Public(), 2, true},
		{"E_C", "C", "node1/C", "node1", "reviewer", f.c.Public(), 2, true},
		{"E_I", "I", "node1/I", "node1", "reviewer", f.i.Public(), 2, true},
		{"E_D", "D", "node1/D", "node1", "reviewer", f.d.Public(), 2, true},
	}
	order := []string{"A", "B", "C", "D", "H", "I", "S1"}
	first := map[string]*record.Record{}
	for _, sp := range specs {
		first[sp.name] = mkEntry(sp.label, sp.name, sp.principal, sp.subj, sp.kind, sp.node, sp.nodeSet, sp.role, zero)
	}
	entriesJSON := make([]any, 0, len(order))
	for _, name := range order {
		e := first[name]
		entriesJSON = append(entriesJSON, map[string]any{
			"body":  hex.EncodeToString(e.Header.Body[:]),
			"entry": name,
		})
	}
	issuerHex := hex.EncodeToString(coordPub[:])
	rosterJSON, err := canon.EncodeJSON(map[string]any{
		"entries": entriesJSON,
		"id":      "fleet",
		"issuer":  issuerHex,
		"version": int64(1),
	})
	if err != nil {
		panic(err)
	}
	rosterDigest := record.MaterialDigest(b.Salt("roster", "material:roster"), rosterJSON)

	entries := map[string]*record.Record{}
	for _, sp := range specs {
		entries[sp.name] = mkEntry(sp.label, sp.name, sp.principal, sp.subj, sp.kind, sp.node, sp.nodeSet, sp.role, rosterDigest)
	}
	eH, eS1, eA, eB, eC, eI, eD := entries["H"], entries["S1"], entries["A"], entries["B"], entries["C"], entries["I"], entries["D"]
	rosterFor := func(entry string) record.Roster {
		return record.Roster{
			Kind: 1, Issuer: coordPub, ID: "fleet", Version: 1,
			Digest: rosterDigest, Entry: entry,
		}
	}
	mkFacts := func(principal string, kind byte, role string, entry *record.Record) []record.Fact {
		ev := entry.Digest()
		facts := make([]record.Fact, 6)
		for i := range facts {
			facts[i] = record.Fact{Mark: 3}
		}
		facts[1] = record.Fact{Value: []byte(principal), Mark: 1, Evidence: &ev}
		facts[4] = record.Fact{Value: []byte{kind}, Mark: 1, Evidence: &ev}
		facts[5] = record.Fact{Value: []byte(role), Mark: 1, Evidence: &ev}
		return facts
	}
	f.bH = b.bindingFacts(f.h, "bH", "H", rosterFor("H"), mkFacts("H", 1, "owner", eH))
	f.bA = b.bindingFacts(f.a, "bA", "A", rosterFor("A"), mkFacts("node1/A", 2, "analyst", eA))
	aH := b.assertionFull(f.coord, "aH", f.h.Public(), "H", 1, "", false)
	aS1 := b.assertionFull(f.coord, "aS1", f.s1.Public(), "S1", 1, "", false)
	aA := b.assertionFull(f.coord, "aA", f.a.Public(), "node1/A", 2, "node1", true)
	aB := b.assertionFull(f.coord, "aB", f.bb.Public(), "node1/B", 2, "node1", true)
	aC := b.assertionFull(f.coord, "aC", f.c.Public(), "node1/C", 2, "node1", true)
	aI := b.assertionFull(f.coord, "aI", f.i.Public(), "node1/I", 2, "node1", true)
	aD := b.assertionFull(f.coord, "aD", f.d.Public(), "node1/D", 2, "node1", true)

	discMat := b.Material("r0", "disc", []byte("disclosure material"))
	stages := []record.Stage{
		{Role: "analyst", Conditions: condNeed2(), Floor: 3},
		{Role: "reviewer", Conditions: condNeed2(), Floor: 3},
	}
	points := []record.Point{{Name: "return", Return: 1}}
	s1Pub := f.s1.Public()
	terms := record.Terms{
		Identifier:       item,
		Salt:             b.Salt("r0", "terms"),
		Outcome:          []byte("outcome"),
		Stages:           stages,
		Owner:            record.Owner{Kind: 2, Key: &s1Pub},
		ChangePermission: 0,
		Grade:            "G3",
		Points:           points,
		Reassignment:     0,
		Dangerous:        record.Dangerous{Categories: []string{"none"}},
		Envelope: &record.Envelope{
			Declarations: declarations(),
			Limits:       termsLimits(discMat),
		},
		RefusalAllowance: 0,
		Dispute:          "none",
	}
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		panic(err)
	}
	termsDig := record.TermsDigest(termsBytes)

	accCond := func(entry *record.Record) []record.AcceptanceCondition {
		ev := entry.Digest()
		return []record.AcceptanceCondition{{Name: "c1", Value: []byte("v1"), Mark: 1, Evidence: &ev}}
	}

	f.origin = sign(f.h, record.Header{
		V: 1, Type: record.TypeOrigin, Item: item, Terms: termsDig,
		Signer: f.h.Public(), Binding: f.bH.Digest(), Roster: rosterFor("H"),
		HLevel: 1, BLevel: 1,
	}, &record.OriginBody{Salt: b.Salt("r0", "body"), Terms: terms})
	originDig := f.origin.Digest()

	f.offer1 = sign(f.h, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: f.h.Public(), Binding: f.bH.Digest(), Prev: [][32]byte{originDig},
		Roster: rosterFor("H"), HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: originDig, OfferPrior: f.h.Public(), OfferReceiver: f.a.Public(),
	}, &record.OfferBody{Salt: b.Salt("r1", "body"), Stage: 0, Role: "analyst"})
	offer1Dig := f.offer1.Digest()

	f.acc3 = sign(f.a, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: f.a.Public(), Binding: f.bA.Digest(), Prev: [][32]byte{offer1Dig},
		Roster: rosterFor("A"), HLevel: 1, BLevel: 1, OfferDigest: offer1Dig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r3", "body"), Role: "analyst",
		Conditions: accCond(eA),
		Permission: record.Permission{Source: 2},
	})

	f.tcfg = trustConfig{
		Issuers:         []trustIssuer{{Key: f.coord.Public(), Name: "coordinator"}},
		Assertions:      []*record.Record{aH, aS1, aA, aB, aC, aI, aD},
		Rosters:         []*record.Record{f.bCoord, eH, eS1, eA, eB, eC, eI, eD},
		EmptyPolicies:   true,
		EmptyPlacements: true,
	}
	return f
}

func putV54Readers(b *Builder, f *v54Base, recs []*record.Record) {
	for _, reader := range []string{"H", "A"} {
		rel := "readers/" + reader + "/4"
		b.putBundle(rel+"/bundle", recs, nil)
		b.putTrust(rel+"/trust", f.tcfg)
		b.addCase(expectedSpec{reader: reader, step: "4", report: reader + "-4.json", exit: 1})
	}
}

// buildF154V54BothGone builds f154-v054-both-gone: the shared tc1 prefix of
// V54(i) to (iv): r0 origin by H with terms naming S1 as owner, r1 offer
// H->A, r3 A's acceptance. The stop is S1's installation claim (owner record,
// beyond tc1 v1). Under the roster tc1 reports the owner unavailable and no
// settled position (tc1 2.3), a listed difference.
func buildF154V54BothGone(b *Builder) {
	const item = "task-154-both-gone"
	f := buildV54Base(b, item)
	recs := []*record.Record{f.bH, f.bA, f.origin, f.offer1, f.acc3}
	putV54Readers(b, f, recs)

	b.setReadme(`f154-v054-both-gone

Blueprint: V54(i) to (iv) (bp26 5.4; bp212 5.4, 3.2.2, 4.4 class 2, 4.5):
installed owner S1 and assignee A both gone. This fixture carries the shared
tc1 prefix: r0 origin by H (reporter, terms naming S1 as owner), r1 offer
H->A, r3 A's acceptance. It stops at S1's installation claim (owner record),
which is beyond tc1 v1. Under the roster tc1 reports the owner unavailable
and no settled position (tc1 2.3), a listed difference.

Stops for the variants sharing this fixture (Q-4, Q-11):
  (i)   S1's installation claim; class 2 records, H's reclaim and decision,
        B's acceptance, the "decision before the claim" and return sub-cases
        are paper.
  (ii)  S1's installation claim; A's change request, C's claim and decision,
        B's acceptance are paper.
  (iii) S1's installation claim; nothing later is an offer or acceptance;
        suspended pending an authorised initiator (O-23); no row names B as
        assignee or receiver.
  (iv)  S1's installation claim; class 2 records, I's change request, C's
        claim and reassignment, B's acceptance paper, with both D-9 variants.

History (one item "task-154-both-gone", G3 org roster fleet version 1, entries
H, S1, A, B, C, I, D; stages 0 analyst and 1 reviewer floor G3; one report point
"return"; terms owner kind 2 key S1; terms with envelope):
  r0 origin by H (entry H); reporter H, first assignee H; owner named S1 by
     the terms (not yet installed).
  r1 offer H->A stage 0 analyst (basis r0), entry H.
  r3 A accepts r1 (stage 0 analyst), entry A, permission source organisation
     roster 2, condition c1 supported citing E_A.
  Offers carry no offer-terms with a roster; acceptances carry no claim at
     G3 (the key binding stands in).

Trust held by every reader: issuers.json pins coordinator K_C; rosters/ holds
b_C (K_C's binding, facts unknown) and entries E_H (human, owner), E_S1
(human, owner), E_A ("node1/A", agent, node "node1", analyst), E_B
("node1/B", agent, node "node1", reviewer), E_C ("node1/C", agent, node
"node1", reviewer), E_I ("node1/I", agent, node "node1", reviewer);
assertions/ holds aH, aS1, aA, aB, aC, aI, aD; policies.json empty;
placements.json empty. Party bindings bH, bA are held with the records. The
roster digest is the material digest (salt label "roster", field
"material:roster") of canonical JSON {"entries":[A,B,C,D,H,I,S1],"id":"fleet",
"issuer":<K_C>,"version":1}, each body the entry's header 11 digest.

Record labels and salts (8.1):
  b_C body; E_H body; E_S1 body; E_A body; E_B body; E_C body; E_I body; E_D body;
  bH body; bA body; aH body; aS1 body; aA body; aB body; aC body; aI body;
  aD body;
  r0 body, terms; r0 material:disc; r1 body; r3 body; roster material:roster.

Readers/steps:
  H/4  check readers/H/4/bundle -t readers/H/4/trust  (r3 Accepted; owner
       unavailable, position unavailable; exit 1)
  A/4  check readers/A/4/bundle -t readers/A/4/trust  (same; exit 1)
`)
}

// buildF154V54BothGoneV builds f154-v054-both-gone-v: V54(v) under the Q-12
// reading with S1 installed; same tc1 prefix, stops at S1's installation
// claim; A's absence (class 2 record) and the described replacement offer are
// beyond tc1 v1 and never built.
func buildF154V54BothGoneV(b *Builder) {
	const item = "task-154-both-gone-v"
	f := buildV54Base(b, item)
	recs := []*record.Record{f.bH, f.bA, f.origin, f.offer1, f.acc3}
	putV54Readers(b, f, recs)

	b.setReadme(`f154-v054-both-gone-v

Blueprint: V54(v) (bp212 5.4; bp26 5.4; Q-12): A unreachable (class 2); its
described replacement offer is cancelled; A returns and signs restoration
under 4.5(r3) marked "unseen acceptance possible". Q-12 reads V54(v) as a
V54 variant with S1 installed, marked inferred; this fixture carries that
reading's tc1 prefix: r0 origin by H (reporter, terms naming S1 as owner),
r1 offer H->A, r3 A's acceptance. It stops at S1's installation claim (owner
record), beyond tc1 v1. Without S1 installed the origin would name H as
owner and the fixture would stop at the class 2 record on A; that reading is
not built. The described replacement offer and everything after it is never
built: tc1 v1 cannot encode described offers (Q-4, Q-11).

History (one item "task-154-both-gone-v", G3 org roster fleet version 1,
entries H, S1, A, B, C, I, D; stages 0 analyst and 1 reviewer floor G3; one
report point "return"; terms owner kind 2 key S1; terms with envelope):
  r0 origin by H (entry H); reporter H, first assignee H; owner named S1 by
     the terms (not yet installed).
  r1 offer H->A stage 0 analyst (basis r0), entry H.
  r3 A accepts r1 (stage 0 analyst), entry A, permission source organisation
     roster 2, condition c1 supported citing E_A.
  Offers carry no offer-terms with a roster; acceptances carry no claim at
     G3 (the key binding stands in).

Trust held by every reader: issuers.json pins coordinator K_C; rosters/ holds
b_C (K_C's binding, facts unknown) and entries E_H (human, owner), E_S1
(human, owner), E_A ("node1/A", agent, node "node1", analyst), E_B
("node1/B", agent, node "node1", reviewer), E_C ("node1/C", agent, node
"node1", reviewer), E_I ("node1/I", agent, node "node1", reviewer);
assertions/ holds aH, aS1, aA, aB, aC, aI, aD; policies.json empty;
placements.json empty. Party bindings bH, bA are held with the records. The
roster digest is the material digest (salt label "roster", field
"material:roster") of canonical JSON {"entries":[A,B,C,D,H,I,S1],"id":"fleet",
"issuer":<K_C>,"version":1}, each body the entry's header 11 digest.

Record labels and salts (8.1):
  b_C body; E_H body; E_S1 body; E_A body; E_B body; E_C body; E_I body; E_D body;
  bH body; bA body; aH body; aS1 body; aA body; aB body; aC body; aI body;
  aD body;
  r0 body, terms; r0 material:disc; r1 body; r3 body; roster material:roster.

Readers/steps:
  H/4  check readers/H/4/bundle -t readers/H/4/trust  (r3 Accepted; owner
       unavailable, position unavailable; exit 1)
  A/4  check readers/A/4/bundle -t readers/A/4/trust  (same; exit 1)
`)
}
