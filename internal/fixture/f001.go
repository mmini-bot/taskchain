package fixture

import "github.com/mmini-bot/taskchain/internal/record"

// buildF001 builds f001-ordinary-g3: the worked example of DESIGN.md section 1
// at G3 with an org roster. The records are never re-signed as no-roster
// (8.2, D-13).
func buildF001(b *Builder) {
	const item = "task-1"
	h := b.Key("H")
	a := b.Key("A")
	bb := b.Key("B")
	issuer := b.Key("issuer")
	bH := b.binding(h, "bH", "H")
	bA := b.binding(a, "bA", "A")
	bB := b.binding(bb, "bB", "B")
	aH := b.assertion(issuer, "aH", h.Public(), "H")
	aA := b.assertion(issuer, "aA", a.Public(), "A")
	aB := b.assertion(issuer, "aB", bb.Public(), "B")

	rosterDigest := record.Digest("taskchain/v1/fixture-roster", []byte(b.name+"\x00org-1"))
	rosterFor := func(entry string) record.Roster {
		return record.Roster{
			Kind: 1, Issuer: issuer.Public(), ID: "org-1", Version: 1,
			Digest: rosterDigest, Entry: entry,
		}
	}
	discMat := b.Material("r0", "disc", []byte("disclosure material"))

	stages := []record.Stage{
		{Role: "analyst", Conditions: condV1(), Floor: 2},
		{Role: "reviewer", Conditions: condV1(), Floor: 2},
		{Role: "owner", Conditions: condV1(), Floor: 3},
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
			Limits:       limits(discMat, h.Public(), a.Public()),
		},
		RefusalAllowance: 0,
		Dispute:          "none",
	}
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		panic(err)
	}
	termsDig := record.TermsDigest(termsBytes)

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
		Conditions: acceptCondV1(),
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
		Conditions: acceptCondV1(),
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
		Conditions: acceptCondV1(),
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
		Issuers:    []trustIssuer{{Key: issuer.Public(), Name: "coordinator"}},
		Assertions: []*record.Record{aH, aA, aB},
	}
	for _, reader := range []string{"H", "A", "B"} {
		for _, st := range steps {
			rel := "readers/" + reader + "/" + st.name
			b.putBundle(rel+"/bundle", st.recs, nil)
			b.putTrust(rel+"/trust", tcfg)
			b.addCase(expectedSpec{
				reader: reader, step: st.name,
				report: reader + "-" + st.name + ".json", exit: 1,
			})
		}
	}

	b.setReadme(`f001-ordinary-g3

Blueprint: bp 1.2 handover at G3 (DESIGN.md section 1 worked example, 8.2).
Never re-signed as no-roster (D-13). M1 checks the roster branches of M-5 and
M-8 as unknown (before M3).

History (one item "task-1"), bp steps:
  r0  origin by H, org roster cited (org-1 version 1, issuer coordinator),
      terms G3 with envelope, stages 0 analyst, 1 reviewer, 2 owner and a
      "return" point marked return.
  r1  offer H->A at stage 0 (basis r0).
  r3  A accepts r1 (stage 0 analyst).
  r6  offer A->B at stage 1 reviewer (basis r3).
  r8  B accepts r6 (stage 1 reviewer).
  r11 B's completion (basis r8), result material "result" of label r11.
  r12 return offer B->H at point "return", stage 2 owner (basis r8).
  r13 H accepts r12 (stage 2 owner).
  r15 H's closure "satisfied" (basis r13).
  Steps 2 and 7 (receipts) make no record; 4, 9, 14, 16 are bundle merges.
  bH, bA, bB are binding statements; aH, aA, aB are the issuer assertions
  for H, A and B in trust/assertions/ (trust also pins the issuer in
  trust/issuers.json).

Record labels and salts (8.1):
  bH body; bA body; bB body; aH body; aA body; aB body;
  r0 body, terms; r0 material:disc; r1 body; r3 body; r6 body; r8 body;
  r11 body, material:result; r12 body; r13 body; r15 body.
Roster digest derives from D("taskchain/v1/fixture-roster", fixture, 0x00,
"org-1"); the roster entry names the acting party.

Readers/steps: H, A and B at merge steps 4, 9, 14 and 16 (step 16 is the
state after closure r15, i.e. after step 15). Before M3 every report has
r3, r8 and r13 Pending; r6, r11, r12 and r15 undetermined; nothing invalid
or Rejected; assignee H; pending A, B, H; state "offered"; exit 1.
  readers/H/4  check readers/H/4/bundle -t readers/H/4/trust
  (and likewise A/4, B/4, H/9, A/9, B/9, H/14, A/14, B/14, H/16, A/16, B/16)
`)
}
