package fixture

import (
	"encoding/hex"

	"github.com/mmini-bot/taskchain/internal/canon"
	"github.com/mmini-bot/taskchain/internal/record"
)

// buildF009 builds f009-roster-negatives: the A8 O1 negative roster cases in
// one fixture directory, one item per variant.
func buildF009(b *Builder) {
	const item = "task-9"
	h := b.Key("H")
	a := b.Key("A")
	bb := b.Key("B")
	coord := b.Key("coordinator")
	coordPub := coord.Public()
	discMat := b.Material("r1", "disc", []byte("disclosure material"))

	terms := record.Terms{
		Identifier:       item,
		Salt:             b.Salt("r0", "terms"),
		Outcome:          []byte("outcome"),
		Stages:           []record.Stage{{Role: "analyst", Conditions: condNeed2(), Floor: 3}},
		Owner:            record.Owner{Kind: 1},
		ChangePermission: 0,
		Grade:            "G3",
		Reassignment:     0,
		Dangerous:        record.Dangerous{Categories: []string{"none"}},
		Envelope: &record.Envelope{
			Declarations: declarations(),
			Limits:       termsLimits(discMat),
		},
		Dispute: "none",
	}
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		panic(err)
	}
	termsDig := record.TermsDigest(termsBytes)

	unknownFacts := make([]record.Fact, 6)
	for i := range unknownFacts {
		unknownFacts[i] = record.Fact{Mark: 3}
	}
	bC := b.bindingFacts(coord, "b_C", "coordinator", record.Roster{Kind: 0}, unknownFacts)
	// bH0 is a no-roster binding for H used only by the source grant.
	bH0 := b.bindingFacts(h, "bH0", "H", record.Roster{Kind: 0}, unknownFacts)

	// Source grant for the "grant to another key" variant: H's standing grant
	// to B, not to the acceptor A.
	mkGrant := func() *record.Record {
		role := "analyst"
		lvl := byte(1)
		return sign(h, record.Header{
			V: 1, Type: record.TypeGrant, Item: item, Terms: termsDig,
			Signer: h.Public(), Binding: bH0.Digest(), Roster: record.Roster{Kind: 0},
			HLevel: 1, BLevel: 1,
			Grantee: bb.Public(), GrantCount: 3, Revocation: 1,
			Lifetime: record.Lifetime{Kind: 0},
		}, &record.GrantBody{
			Salt: b.Salt("g1", "body"),
			Scope: record.Scope{
				Item: item, Terms: termsDig,
				Acts: []record.GrantAct{{Act: 1, Role: &role}, {Act: 2, Level: &lvl}},
				Data: [][32]byte{discMat},
			},
		})
	}
	grant := mkGrant()

	type ecfg struct {
		label  string
		role   string
		grade  byte
		fresh  *record.Freshness
		source [32]byte
		grants [][32]byte
	}

	type fx9 struct {
		id           string
		rosterDigest [32]byte
		eH, eA, eB   *record.Record
		bH, bA       *record.Record
		aH, aA       *record.Record
		origin       *record.Record
		offer        *record.Record
		acc          *record.Record
		recs         []*record.Record
	}

	mkEntry := func(id string, ver uint64, digest [32]byte, label, name, principal, role string,
		subj [32]byte, kind byte, node string, nodeSet bool, grade byte, fresh *record.Freshness, source [32]byte) *record.Record {
		hdr := record.Header{
			V: 1, Type: record.TypeRoster, Item: "-", Signer: coordPub,
			Binding: bC.Digest(),
			Roster: record.Roster{
				Kind: 1, Issuer: coordPub, ID: id, Version: ver, Digest: digest, Entry: name,
			},
			HLevel: 1, BLevel: 1,
			Subject: subj, Principal: principal, AssertionKind: kind,
			Node: node, NodeSet: nodeSet,
		}
		body := &record.RosterBody{
			Salt:      b.Salt(label, "body"),
			Grade:     grade,
			Roles:     []record.RosterRole{{Role: role, Level: 1, Conditions: []record.RosterCondition{{Name: "c1", Need: 2, Value: []byte("v1")}}}},
			Source:    source,
			Freshness: fresh,
		}
		return sign(coord, hdr, body)
	}

	mk := func(name string, c ecfg) *fx9 {
		id := "fleet-" + name
		var zero [32]byte
		eH0 := mkEntry(id, 1, zero, "E_H", "H", "H", "owner", h.Public(), 1, "", false, 3, nil, zero)
		eA0 := mkEntry(id, 1, zero, c.label, "A", "node1/A", c.role, a.Public(), 2, "node1", true, c.grade, c.fresh, c.source)
		eB0 := mkEntry(id, 1, zero, "E_B", "B", "node1/B", "reviewer", bb.Public(), 2, "node1", true, 3, nil, zero)
		arr := make([]any, 0, 3)
		for _, e := range []*record.Record{eA0, eB0, eH0} {
			arr = append(arr, map[string]any{
				"body":  hex.EncodeToString(e.Header.Body[:]),
				"entry": e.Header.Roster.Entry,
			})
		}
		js, err := canon.EncodeJSON(map[string]any{
			"entries": arr,
			"id":      id,
			"issuer":  hex.EncodeToString(coordPub[:]),
			"version": int64(1),
		})
		if err != nil {
			panic(err)
		}
		rd := record.MaterialDigest(b.Salt("roster", "material:roster"), js)
		eH := mkEntry(id, 1, rd, "E_H", "H", "H", "owner", h.Public(), 1, "", false, 3, nil, zero)
		eA := mkEntry(id, 1, rd, c.label, "A", "node1/A", c.role, a.Public(), 2, "node1", true, c.grade, c.fresh, c.source)
		eB := mkEntry(id, 1, rd, "E_B", "B", "node1/B", "reviewer", bb.Public(), 2, "node1", true, 3, nil, zero)
		rosterFor := func(entry string) record.Roster {
			return record.Roster{Kind: 1, Issuer: coordPub, ID: id, Version: 1, Digest: rd, Entry: entry}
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
		bH := b.bindingFacts(h, "bH", "H", rosterFor("H"), mkFacts("H", 1, "owner", eH))
		bA := b.bindingFacts(a, "bA", "A", rosterFor("A"), mkFacts("node1/A", 2, "analyst", eA))
		aH := b.assertionFull(coord, "aH", h.Public(), "H", 1, "", false)
		aA := b.assertionFull(coord, "aA", a.Public(), "node1/A", 2, "node1", true)
		origin := sign(h, record.Header{
			V: 1, Type: record.TypeOrigin, Item: item, Terms: termsDig,
			Signer: h.Public(), Binding: bH.Digest(), Roster: rosterFor("H"),
			HLevel: 1, BLevel: 1,
		}, &record.OriginBody{Salt: b.Salt("r0", "body"), Terms: terms})
		originDig := origin.Digest()
		offer := sign(h, record.Header{
			V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
			Signer: h.Public(), Binding: bH.Digest(), Prev: [][32]byte{originDig},
			Roster: rosterFor("H"), HLevel: 1, BLevel: 1,
			OfferKind: 1, OfferBasis: originDig, OfferPrior: h.Public(), OfferReceiver: a.Public(),
		}, &record.OfferBody{
			Salt: b.Salt("r1", "body"), Stage: 0, Role: "analyst", Grants: c.grants,
		})
		offerDig := offer.Digest()
		ev := eA.Digest()
		acc := sign(a, record.Header{
			V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
			Signer: a.Public(), Binding: bA.Digest(), Prev: [][32]byte{offerDig},
			Roster: rosterFor("A"), HLevel: 1, BLevel: 1, OfferDigest: offerDig,
		}, &record.AcceptanceBody{
			Salt: b.Salt("r3", "body"), Role: "analyst",
			Conditions: []record.AcceptanceCondition{{Name: "c1", Value: []byte("v1"), Mark: 1, Evidence: &ev}},
			Permission: record.Permission{Source: 2, Grants: c.grants},
		})
		recs := []*record.Record{bH, bA, origin, offer, acc}
		return &fx9{
			id: id, rosterDigest: rd,
			eH: eH, eA: eA, eB: eB, bH: bH, bA: bA, aH: aH, aA: aA,
			origin: origin, offer: offer, acc: acc, recs: recs,
		}
	}

	putVariant := func(step string, f *fx9, rosters []*record.Record, placements []trustPlacement, extra []*record.Record, relied []string, exit int) {
		recs := append([]*record.Record{}, f.recs...)
		recs = append(recs, extra...)
		trustList := append([]*record.Record{bC}, rosters...)
		rel := "readers/H/" + step
		b.putBundle(rel+"/bundle", recs, nil)
		b.putTrust(rel+"/trust", trustConfig{
			Issuers:         []trustIssuer{{Key: coordPub, Name: "coordinator"}},
			Assertions:      []*record.Record{f.aH, f.aA},
			Rosters:         trustList,
			Placements:      placements,
			EmptyPolicies:   true,
			EmptyPlacements: len(placements) == 0,
		})
		b.addCase(expectedSpec{
			reader: "H", step: step, report: "H-" + step + ".json",
			relied: relied, exit: exit,
		})
	}
	allEntries := func(f *fx9, extra ...*record.Record) []*record.Record {
		out := []*record.Record{f.eH, f.eA, f.eB}
		out = append(out, extra...)
		return out
	}

	// 1. Missing entry: the acceptor's entry is not held -> Pending.
	fMissing := mk("missing", ecfg{label: "E_A", role: "analyst", grade: 3})
	putVariant("1-missing", fMissing, []*record.Record{fMissing.eH, fMissing.eB}, nil, nil, nil, 1)

	// 2. Role not held -> Rejected.
	fRole := mk("role", ecfg{label: "E_A", role: "reviewer", grade: 3})
	putVariant("2-role", fRole, allEntries(fRole), nil, nil, nil, 2)

	// 3. Lower grade: entry grade 2 below floor G3 -> Rejected.
	fGrade := mk("grade", ecfg{label: "E_A", role: "analyst", grade: 2})
	putVariant("3-grade", fGrade, allEntries(fGrade), nil, nil, nil, 2)

	// 4. Stale by placement -> Rejected.
	fStale := mk("stale", ecfg{label: "E_A", role: "analyst", grade: 3,
		fresh: &record.Freshness{Clock: "c", Until: "t1"}})
	putVariant("4-stale", fStale, allEntries(fStale),
		[]trustPlacement{{Clock: "c", Point: "t1", Record: fStale.acc.Digest(), Side: "after"}},
		nil, nil, 2)

	// 5. Later version unordered: a version 2 entry differs (grade 4) with no
	// effective point -> Pending.
	fLater := mk("later", ecfg{label: "E_A", role: "analyst", grade: 3})
	v2Digest := record.MaterialDigest(b.Salt("roster", "material:roster"), []byte("fleet-later version 2"))
	eAV2 := mkEntry(fLater.id, 2, v2Digest, "E_A_v2", "A", "node1/A", "analyst", a.Public(), 2, "node1", true, 4, nil, [32]byte{})
	putVariant("5-later", fLater, allEntries(fLater, eAV2), nil, nil, nil, 1)

	// 6. Equivocation: a second authenticated entry of version 1 sharing the
	// subject, named differently (outside the acceptance's history).
	fEquiv := mk("equiv", ecfg{label: "E_A", role: "analyst", grade: 3})
	eA2 := mkEntry(fEquiv.id, 1, fEquiv.rosterDigest, "E_A2", "A2", "node1/A", "analyst", a.Public(), 2, "node1", true, 3, nil, [32]byte{})
	putVariant("6-equiv", fEquiv, allEntries(fEquiv, eA2), nil, nil, nil, 1)
	accDig := fEquiv.acc.Digest()
	putVariant("6b-equiv-relied", fEquiv, allEntries(fEquiv, eA2), nil, nil,
		[]string{hex.EncodeToString(accDig[:])}, 3)

	// 7. Placement conflict: the acceptance is placed both before and after the
	// entry's until -> Pending.
	fConflict := mk("conflict", ecfg{label: "E_A", role: "analyst", grade: 3,
		fresh: &record.Freshness{Clock: "c", Until: "t1"}})
	putVariant("7-conflict", fConflict, allEntries(fConflict),
		[]trustPlacement{
			{Clock: "c", Point: "t1", Record: fConflict.acc.Digest(), Side: "after"},
			{Clock: "c", Point: "t1", Record: fConflict.acc.Digest(), Side: "before"},
		}, nil, nil, 1)

	// 8. Grant to another key: the entry records a delegation to a grant whose
	// grantee is B, not the acceptor A -> Rejected.
	fGrant := mk("grant", ecfg{label: "E_A", role: "analyst", grade: 3,
		source: grant.Digest(), grants: [][32]byte{grant.Digest()}})
	putVariant("8-grant", fGrant, allEntries(fGrant), nil,
		[]*record.Record{bH0, grant}, nil, 2)

	b.setReadme(`f009-roster-negatives

Blueprint: DESIGN-M3 A8 O1, negative roster cases. One item "task-9" per
variant: G3 roster kind 1, issuer K_C, stage 0 "analyst" floor 3, stage
condition c1 at need 2; H origins and offers to A; A accepts (r3) with
permission source 2 and condition c1 supported citing entry E_A. Trust holds
b_C, the roster entries, issuer assertions aH and aA, the coordinator pin,
policies.json (empty) and placements.

Variants (reader H, each a step):
  1-missing    E_A is not held: M-5 unknown (roster-entry-missing), M-4
               unknown on the need-2 condition, M-8 passes on assertions;
               Pending; assignee H; exit 1.
  2-role       E_A holds only role "reviewer"; M-5 fails (role-not-held);
               Rejected; exit 2.
  3-grade      E_A grade 2 is below the stage floor G3 (its grade combines
               with the assertion to the lowest grade 2); M-8 fails
               (floor-not-met); Rejected; exit 2.
  4-stale      E_A has freshness c@t1 and a placement puts r3 after c@t1;
               M-5 fails (roster/stale); Rejected; exit 2.
  5-later      a version 2 entry for the same subject differs in a used
               field (grade 4) with no effective point; M-5 unknown
               (roster/superseded-unordered); Pending; exit 1.
  6-equiv      a second authenticated version 1 entry E_A2 shares subject A
               with a different record digest; equivocation outside r3's
               history; M-5 fail outside the history -> Pending; exit 1.
  6b-equiv-relied  the same with --relied r3 -> Mismatch; exit 3.
  7-conflict   E_A freshness c@t1 with r3 placed both after and before it;
               M-5 unknown (roster/placement-conflict); Pending; exit 1.
  8-grant      E_A source is H's standing grant to B (not the acceptor);
               the acceptance and offer cite it; M-5 fails
               (no-positive-grant); Rejected; exit 2.

Record labels and salts (8.1): b_C body; bH0 body; g1 body; E_H body;
E_A body; E_B body; E_A_v2 body; E_A2 body; bH body; bA body; aH body;
aA body; r0 body, terms; r1 body; r3 body; r1 material:disc; roster
material:roster.
`)
}
