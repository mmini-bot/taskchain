package fixture

import (
	"encoding/hex"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/record"
)

// condNeed2 returns the f001 stage condition at need 2 (the issuer attests it).
func condNeed2() []record.StageCondition {
	return []record.StageCondition{{Name: "c1", Need: 2, Value: []byte("v1")}}
}

// buildF001 builds f001-ordinary-g3: the worked example of DESIGN.md section 1
// at G3 with an org roster. From M3 the reader holds the roster entries
// (roster/, type 20), the issuer binding b_C, issuer assertions, pins and
// supported marks on the players' bindings and the acceptances' conditions.
func buildF001(b *Builder) {
	const item = "task-1"
	h := b.Key("H")
	a := b.Key("A")
	bb := b.Key("B")
	coord := b.Key("coordinator")

	// b_C, the issuer's binding statement (facts unknown).
	unknownFacts := make([]record.Fact, 6)
	for i := range unknownFacts {
		unknownFacts[i] = record.Fact{Mark: 3}
	}
	bC := b.bindingFacts(coord, "b_C", "coordinator", record.Roster{Kind: 0}, unknownFacts)

	// The roster digest is the material digest (salt label "roster", field
	// "material:roster") of the canonical JSON naming the entries A, B, H.
	mkEntry := func(label, entryName, principal string, subj [32]byte, kind byte, node string, nodeSet bool, role string, digest [32]byte) *record.Record {
		hdr := record.Header{
			V: 1, Type: record.TypeRoster, Item: "-", Signer: coord.Public(),
			Binding: bC.Digest(),
			Roster: record.Roster{
				Kind: 1, Issuer: coord.Public(), ID: "fleet", Version: 1,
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
		return sign(coord, hdr, body)
	}
	// First pass: body digests do not depend on the roster digest.
	var zero [32]byte
	eH0 := mkEntry("E_H", "H", "H", h.Public(), 1, "", false, "owner", zero)
	eA0 := mkEntry("E_A", "A", "node1/A", a.Public(), 2, "node1", true, "analyst", zero)
	eB0 := mkEntry("E_B", "B", "node1/B", bb.Public(), 2, "node1", true, "reviewer", zero)
	entriesJSON := make([]any, 0, 3)
	for _, e := range []struct {
		name string
		rec  *record.Record
	}{{"A", eA0}, {"B", eB0}, {"H", eH0}} {
		entriesJSON = append(entriesJSON, map[string]any{
			"body":  hex.EncodeToString(e.rec.Header.Body[:]),
			"entry": e.name,
		})
	}
	coordPub := coord.Public()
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

	rosterFor := func(entry string) record.Roster {
		return record.Roster{
			Kind: 1, Issuer: coord.Public(), ID: "fleet", Version: 1,
			Digest: rosterDigest, Entry: entry,
		}
	}
	eH := mkEntry("E_H", "H", "H", h.Public(), 1, "", false, "owner", rosterDigest)
	eA := mkEntry("E_A", "A", "node1/A", a.Public(), 2, "node1", true, "analyst", rosterDigest)
	eB := mkEntry("E_B", "B", "node1/B", bb.Public(), 2, "node1", true, "reviewer", rosterDigest)

	// Party bindings mark principal, human kind and permission supported,
	// citing the party's entry; the rest unknown.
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
	bH := b.bindingFacts(h, "bH", "H", rosterFor("H"), mkFacts("H", 1, "owner", eH))
	bA := b.bindingFacts(a, "bA", "A", rosterFor("A"), mkFacts("node1/A", 2, "analyst", eA))
	bB := b.bindingFacts(bb, "bB", "B", rosterFor("B"), mkFacts("node1/B", 2, "reviewer", eB))

	// Assertions by the coordinator, matching each entry, no freshness.
	aH := b.assertionFull(coord, "aH", h.Public(), "H", 1, "", false)
	aA := b.assertionFull(coord, "aA", a.Public(), "node1/A", 2, "node1", true)
	aB := b.assertionFull(coord, "aB", bb.Public(), "node1/B", 2, "node1", true)

	discMat := b.Material("r0", "disc", []byte("disclosure material"))

	stages := []record.Stage{
		{Role: "analyst", Conditions: condNeed2(), Floor: 2},
		{Role: "reviewer", Conditions: condNeed2(), Floor: 2},
		{Role: "owner", Conditions: condNeed2(), Floor: 3},
	}
	points := []record.Point{{Name: "completion", Return: 0}, {Name: "return", Return: 1}}
	terms := record.Terms{
		Identifier: item,
		Salt:       b.Salt("r0", "terms"),
		Outcome:    []byte("outcome"),
		Stages:     stages,
		Owner:      record.Owner{Kind: 1},
		// ChangePermission 0.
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

	// Acceptances mark the need-2 stage condition supported, citing the
	// signer's entry.
	accCond := func(entry *record.Record) []record.AcceptanceCondition {
		ev := entry.Digest()
		return []record.AcceptanceCondition{{Name: "c1", Value: []byte("v1"), Mark: 1, Evidence: &ev}}
	}

	origin := sign(h, record.Header{
		V: 1, Type: record.TypeOrigin, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Roster: rosterFor("H"),
		HLevel: 1, BLevel: 1,
	}, &record.OriginBody{Salt: b.Salt("r0", "body"), Terms: terms})
	originDig := origin.Digest()

	offer1 := sign(h, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Prev: [][32]byte{originDig},
		Roster: rosterFor("H"), HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: originDig, OfferPrior: h.Public(), OfferReceiver: a.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r1", "body"), Stage: 0, Role: "analyst",
	})
	offer1Dig := offer1.Digest()

	acc3 := sign(a, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: a.Public(), Binding: bA.Digest(), Prev: [][32]byte{offer1Dig},
		Roster: rosterFor("A"), HLevel: 1, BLevel: 1, OfferDigest: offer1Dig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r3", "body"), Role: "analyst",
		Conditions: accCond(eA),
		Permission: record.Permission{Source: 2},
	})
	acc3Dig := acc3.Digest()

	offer6 := sign(a, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: a.Public(), Binding: bA.Digest(), Prev: [][32]byte{acc3Dig},
		Roster: rosterFor("A"), HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: acc3Dig, OfferPrior: a.Public(), OfferReceiver: bb.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r6", "body"), Stage: 1, Role: "reviewer",
	})
	offer6Dig := offer6.Digest()

	acc8 := sign(bb, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: bb.Public(), Binding: bB.Digest(), Prev: [][32]byte{offer6Dig},
		Roster: rosterFor("B"), HLevel: 1, BLevel: 1, OfferDigest: offer6Dig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r8", "body"), Role: "reviewer",
		Conditions: accCond(eB),
		Permission: record.Permission{Source: 2},
	})
	acc8Dig := acc8.Digest()

	resultMat := b.Material("r11", "result", []byte("result"))
	completion11 := sign(bb, record.Header{
		V: 1, Type: record.TypeCompletion, Item: item, Terms: termsDig,
		Signer: bb.Public(), Binding: bB.Digest(), Prev: [][32]byte{acc8Dig},
		Roster: rosterFor("B"), HLevel: 1, BLevel: 1, Basis: acc8Dig,
	}, &record.CompletionBody{
		Salt: b.Salt("r11", "body"), Result: resultMat, Criteria: []string{"c1"},
	})

	offer12 := sign(bb, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: bb.Public(), Binding: bB.Digest(), Prev: [][32]byte{acc8Dig},
		Roster: rosterFor("B"), HLevel: 1, BLevel: 1,
		OfferKind: 2, OfferBasis: acc8Dig, OfferPrior: bb.Public(), OfferReceiver: h.Public(),
		OfferPoint: "return", OfferPointSet: true,
	}, &record.OfferBody{
		Salt: b.Salt("r12", "body"), Stage: 2, Role: "owner",
	})
	offer12Dig := offer12.Digest()

	acc13 := sign(h, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Prev: [][32]byte{offer12Dig},
		Roster: rosterFor("H"), HLevel: 1, BLevel: 1, OfferDigest: offer12Dig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r13", "body"), Role: "owner",
		Conditions: accCond(eH),
		Permission: record.Permission{Source: 2},
	})
	acc13Dig := acc13.Digest()

	closure15 := sign(h, record.Header{
		V: 1, Type: record.TypeClosure, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Prev: [][32]byte{acc13Dig},
		Roster: rosterFor("H"), HLevel: 1, BLevel: 1, Outcome: 1, Basis: acc13Dig,
	}, &record.ClosureBody{Salt: b.Salt("r15", "body"), Note: []byte("satisfied")})

	// Readers H, A and B at each bundle merge step 4, 9, 14 and 16.
	// Step 16 holds the full history through closure r15 (the state "after
	// step 15" of DESIGN.md 8.2).
	steps := []struct {
		name string
		recs []*record.Record
	}{
		{"4", []*record.Record{bH, bA, bB, origin, offer1, acc3}},
		{"9", []*record.Record{bH, bA, bB, origin, offer1, acc3, offer6, acc8}},
		{"14", []*record.Record{bH, bA, bB, origin, offer1, acc3, offer6, acc8, completion11, offer12, acc13}},
		{"16", []*record.Record{bH, bA, bB, origin, offer1, acc3, offer6, acc8, completion11, offer12, acc13, closure15}},
	}
	tcfg := trustConfig{
		Issuers:         []trustIssuer{{Key: coord.Public(), Name: "coordinator"}},
		Assertions:      []*record.Record{aH, aA, aB},
		Rosters:         []*record.Record{bC, eH, eA, eB},
		EmptyPolicies:   true,
		EmptyPlacements: true,
	}
	for _, reader := range []string{"H", "A", "B"} {
		for _, st := range steps {
			rel := "readers/" + reader + "/" + st.name
			b.putBundle(rel+"/bundle", st.recs, nil)
			b.putTrust(rel+"/trust", tcfg)
			b.addCase(expectedSpec{
				reader: reader, step: st.name,
				report: reader + "-" + st.name + ".json", exit: 0,
			})
		}
	}

	b.setReadme(`f001-ordinary-g3

Blueprint: bp 1.2 handover at G3 (DESIGN.md section 1 worked example, 8.2).
From M3 the G3 path is complete: roster entries, issuer binding, assertions,
pins and supported marks make r3, r8 and r13 Accepted.

History (one item "task-1"), bp steps:
  r0  origin by H, org roster cited (fleet version 1, issuer K_C, entry H),
      terms G3 with envelope, stages 0 analyst (floor 2), 1 reviewer
      (floor 2), 2 owner (floor 3), stage condition c1 at need 2, and a
      "return" point marked return.
  r1  offer H->A at stage 0 (basis r0), roster entry H.
  r3  A accepts r1 (stage 0 analyst); body source 2, no grants; c1 supported
      citing E_A.
  r6  offer A->B at stage 1 reviewer (basis r3), roster entry A.
  r8  B accepts r6 (stage 1 reviewer); c1 supported citing E_B.
  r11 B's completion (basis r8), result material "result" of label r11.
  r12 return offer B->H at point "return", stage 2 owner (basis r8), entry B.
  r13 H accepts r12 (stage 2 owner); c1 supported citing E_H.
  r15 H's closure "satisfied" (basis r13).
  Steps 2 and 7 (receipts) make no record; 4, 9, 14, 16 are bundle merges.

Trust evidence held by every reader at every step (trust/):
  rosters/b_C, the coordinator K_C's binding statement (party "coordinator",
      header 8 kind 0, facts unknown);
  rosters/E_H, E_A, E_B, the roster entries (type 20) for H (human, role
      owner), A ("node1/A", agent, node "node1", analyst) and B ("node1/B",
      agent, node "node1", reviewer): each signed by K_C, header 6 b_C,
      header 8 kind 1 issuer K_C id "fleet" version 1 digest the roster
      digest entry H/A/B, hlevel 1, blevel 1; body grade 3 (not anchored),
      one role at level 1 with stage condition c1 at need 2 value "v1",
      source zero, no freshness or effective point;
  assertions/aH, aA, aB, one per key by K_C, matching each entry, no
      freshness;
  issuers.json pins K_C ("coordinator"); policies.json pins none (the origin
      cites none); placements.json empty.
The roster digest is the material digest (salt label "roster", field
"material:roster") of the canonical JSON {"entries":[{body A},{body B},
{body H}],"id":"fleet","issuer":<K_C>,"version":1}, each body the entry's
header 11 digest.
Party bindings bH, bA, bB mark principal, human kind and permission supported
citing the party's entry; the other three facts unknown. Record labels and
salts (8.1):
  b_C body; E_H body; E_A body; E_B body; bH body; bA body; bB body;
  aH body; aA body; aB body;
  r0 body, terms; r0 material:disc; r1 body; r3 body; r6 body; r8 body;
  r11 body, material:result; r12 body; r13 body; r15 body;
  roster material:roster.

Readers/steps: H, A and B at merge steps 4, 9, 14 and 16 (step 16 is the
state after closure r15, i.e. after step 15). From M3: r3, r8 and r13
Accepted (M-5 and M-8 pass; M-7 deferred); every other record valid; nothing
undetermined, invalid or ignored; assignee B after step 9; "closed-satisfied"
after step 15, owner H, no pending parties; exit 0.
  readers/H/4  check readers/H/4/bundle -t readers/H/4/trust
  (and likewise A/4, B/4, H/9, A/9, B/9, H/14, A/14, B/14, H/16, A/16, B/16)
`)
}
