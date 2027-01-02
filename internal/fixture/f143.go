package fixture

import (
	"encoding/hex"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

// g3Base holds the shared G3 organisation-roster prefix used by f143, f144
// and f149: origin r0, offer r1 H->A, acceptance r3, offer r6 A->B and
// acceptance r8 (when built), with roster entries and assertions held in the
// reader's trust evidence.
type g3Base struct {
	h, a, bb, c *keys.Key
	coord       *keys.Key
	bCoord      *record.Record
	bH, bA, bB  *record.Record
	eH, eA      *record.Record
	eB, eC      *record.Record
	aH, aA      *record.Record
	aB, aC      *record.Record
	origin      *record.Record
	offer1      *record.Record
	acc3        *record.Record
	offer6      *record.Record
	acc8        *record.Record
	tcfg        trustConfig
}

// buildG3Base builds the G3 org-roster prefix for item. withC adds party C's
// roster entry and assertion; windows puts an advisory window body on each
// offer; withSecond adds offer r6 and acceptance r8.
func buildG3Base(b *Builder, item string, withC, windows, withSecond bool) *g3Base {
	f := &g3Base{
		h: b.Key("H"), a: b.Key("A"), bb: b.Key("B"), coord: b.Key("coordinator"),
	}
	if withC {
		f.c = b.Key("C")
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
		{"E_A", "A", "node1/A", "node1", "analyst", f.a.Public(), 2, true},
		{"E_B", "B", "node1/B", "node1", "reviewer", f.bb.Public(), 2, true},
	}
	if withC {
		specs = append(specs, entrySpec{"E_C", "C", "node1/C", "node1", "reviewer", f.c.Public(), 2, true})
	}
	// Canonical entry order by entry name: A, B, (C), H.
	order := []string{"A", "B"}
	if withC {
		order = append(order, "C")
	}
	order = append(order, "H")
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
	f.eH, f.eA, f.eB = entries["H"], entries["A"], entries["B"]
	if withC {
		f.eC = entries["C"]
	}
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
	f.bH = b.bindingFacts(f.h, "bH", "H", rosterFor("H"), mkFacts("H", 1, "owner", f.eH))
	f.bA = b.bindingFacts(f.a, "bA", "A", rosterFor("A"), mkFacts("node1/A", 2, "analyst", f.eA))
	f.bB = b.bindingFacts(f.bb, "bB", "B", rosterFor("B"), mkFacts("node1/B", 2, "reviewer", f.eB))
	f.aH = b.assertionFull(f.coord, "aH", f.h.Public(), "H", 1, "", false)
	f.aA = b.assertionFull(f.coord, "aA", f.a.Public(), "node1/A", 2, "node1", true)
	f.aB = b.assertionFull(f.coord, "aB", f.bb.Public(), "node1/B", 2, "node1", true)
	if withC {
		f.aC = b.assertionFull(f.coord, "aC", f.c.Public(), "node1/C", 2, "node1", true)
	}

	discMat := b.Material("r0", "disc", []byte("disclosure material"))
	stages := []record.Stage{
		{Role: "analyst", Conditions: condNeed2(), Floor: 3},
		{Role: "reviewer", Conditions: condNeed2(), Floor: 3},
	}
	points := []record.Point{{Name: "return", Return: 1}}
	terms := record.Terms{
		Identifier:       item,
		Salt:             b.Salt("r0", "terms"),
		Outcome:          []byte("outcome"),
		Stages:           stages,
		Owner:            record.Owner{Kind: 1},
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
	window := func() *record.Window {
		if !windows {
			return nil
		}
		return &record.Window{Clock: "day", Point: "one"}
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
	}, &record.OfferBody{
		Salt: b.Salt("r1", "body"), Stage: 0, Role: "analyst", Window: window(),
	})
	offer1Dig := f.offer1.Digest()

	f.acc3 = sign(f.a, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: f.a.Public(), Binding: f.bA.Digest(), Prev: [][32]byte{offer1Dig},
		Roster: rosterFor("A"), HLevel: 1, BLevel: 1, OfferDigest: offer1Dig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r3", "body"), Role: "analyst",
		Conditions: accCond(f.eA),
		Permission: record.Permission{Source: 2},
	})
	acc3Dig := f.acc3.Digest()

	if withSecond {
		f.offer6 = sign(f.a, record.Header{
			V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
			Signer: f.a.Public(), Binding: f.bA.Digest(), Prev: [][32]byte{acc3Dig},
			Roster: rosterFor("A"), HLevel: 1, BLevel: 1,
			OfferKind: 1, OfferBasis: acc3Dig, OfferPrior: f.a.Public(), OfferReceiver: f.bb.Public(),
		}, &record.OfferBody{
			Salt: b.Salt("r6", "body"), Stage: 1, Role: "reviewer", Window: window(),
		})
		offer6Dig := f.offer6.Digest()

		f.acc8 = sign(f.bb, record.Header{
			V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
			Signer: f.bb.Public(), Binding: f.bB.Digest(), Prev: [][32]byte{offer6Dig},
			Roster: rosterFor("B"), HLevel: 1, BLevel: 1, OfferDigest: offer6Dig,
		}, &record.AcceptanceBody{
			Salt: b.Salt("r8", "body"), Role: "reviewer",
			Conditions: accCond(f.eB),
			Permission: record.Permission{Source: 2},
		})
	}

	assertions := []*record.Record{f.aH, f.aA, f.aB}
	rosters := []*record.Record{f.bCoord, f.eH, f.eA, f.eB}
	if withC {
		assertions = append(assertions, f.aC)
		rosters = append(rosters, f.eC)
	}
	f.tcfg = trustConfig{
		Issuers:         []trustIssuer{{Key: f.coord.Public(), Name: "coordinator"}},
		Assertions:      assertions,
		Rosters:         rosters,
		EmptyPolicies:   true,
		EmptyPlacements: true,
	}
	return f
}

// buildF143 builds f143-v043-stuck-assignee: the tc1 G3 prefix of V43 (origin
// H, offer H->A, A's acceptance r3), read by H, A and B at step 4. The class 2
// stuck record x1, reassignment decision x2, refusal r7 and class 1 record x3
// are beyond tc1 and remain paper on the sheet.
func buildF143(b *Builder) {
	const item = "task-143"
	f := buildG3Base(b, item, false, false, false)
	recs := []*record.Record{f.bH, f.bA, f.bB, f.origin, f.offer1, f.acc3}
	for _, reader := range []string{"H", "A", "B"} {
		rel := "readers/" + reader + "/4"
		b.putBundle(rel+"/bundle", recs, nil)
		b.putTrust(rel+"/trust", f.tcfg)
		b.addCase(expectedSpec{reader: reader, step: "4", report: reader + "-4.json", exit: 0})
	}

	b.setReadme(`f143-v043-stuck-assignee

Blueprint: V43 (bp26 5.4; bp212 3.7 rule 5, 4.4 class 2 and class 1): a stuck
assignee and the owner's decision for B. This fixture carries the tc1 prefix
to A's acceptance r3 (steps 00 to 04); the class 2 stuck record x1,
reassignment decision x2, refusal r7 or silence and class 1 record x3 are
beyond tc1 v1 and remain paper on the sheet (Q-4, Q-11).

History (one item "task-143", G3 org roster fleet version 1, entries H, A, B;
stages 0 analyst and 1 reviewer floor G3; one report point "return"; terms
with envelope):
  r0 origin by H (entry H); H reporter, default owner, first assignee.
  r1 offer H->A stage 0 analyst (basis r0), entry H.
  r3 A accepts r1 (stage 0 analyst), entry A, permission source organisation
     roster 2, condition c1 supported citing E_A.
  Offers carry no offer-terms with a roster; acceptances carry no claim at
     G3 (the key binding stands in).

Trust held by every reader: issuers.json pins coordinator K_C; rosters/ holds
b_C (K_C's binding, facts unknown) and entries E_H (human, owner), E_A
("node1/A", agent, node "node1", analyst), E_B ("node1/B", agent, node
"node1", reviewer); assertions/ holds aH, aA, aB; policies.json empty;
placements.json empty. Party bindings bH, bA, bB are held with the records.
The roster digest is the material digest (salt label "roster", field
"material:roster") of canonical JSON {"entries":[A,B,H],"id":"fleet",
"issuer":<K_C>,"version":1}, each body the entry's header 11 digest.

Record labels and salts (8.1):
  b_C body; E_H body; E_A body; E_B body; bH body; bA body; bB body;
  aH body; aA body; aB body;
  r0 body, terms; r0 material:disc; r1 body; r3 body; roster material:roster.

Readers/steps:
  H/4  check readers/H/4/bundle -t readers/H/4/trust  (r3 Accepted, assignee A,
       owner H; exit 0)
  A/4  check readers/A/4/bundle -t readers/A/4/trust  (r3 Accepted, assignee A,
       owner H; exit 0)
  B/4  check readers/B/4/bundle -t readers/B/4/trust  (r3 Accepted, assignee A,
       owner H; exit 0)
`)
}
