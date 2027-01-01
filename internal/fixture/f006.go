package fixture

import "github.com/mmini-bot/taskchain/internal/record"

// buildF006 builds f006-conflicting-acceptance.
func buildF006(b *Builder) {
	const item = "task-6"
	h := b.Key("H")
	a := b.Key("A")
	bb := b.Key("B")
	c := b.Key("C")
	bH := b.binding(h, "bH", "H")
	bA := b.binding(a, "bA", "A")
	bB := b.binding(bb, "bB", "B")
	bC := b.binding(c, "bC", "C")

	discMat := b.Material("r1", "disc", []byte("disclosure material"))
	dataDig := b.Material("r1", "data", []byte("exposed data"))
	stages := []record.Stage{
		{Role: "analyst", Conditions: condV1(), Floor: 1},
		{Role: "reviewer", Conditions: condV1(), Floor: 1},
	}
	terms := g1Terms(b, "r0", item, stages, nil, nil, discMat, h.Public(), a.Public())
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		panic(err)
	}
	termsDig := record.TermsDigest(termsBytes)

	ot1 := offerTerms(b, "r1", "analyst", nil, discMat, h.Public(), a.Public(), 1, dataDig)
	ot1Bytes, err := record.EncodeOfferTerms(ot1)
	if err != nil {
		panic(err)
	}
	ot1Dig := record.OfferTermsDigest(ot1Bytes)

	ot6 := offerTerms(b, "r6", "reviewer", nil, discMat, a.Public(), bb.Public(), 1, dataDig)
	ot6Bytes, err := record.EncodeOfferTerms(ot6)
	if err != nil {
		panic(err)
	}
	ot6Dig := record.OfferTermsDigest(ot6Bytes)

	ot6c := offerTerms(b, "r6c", "reviewer", nil, discMat, a.Public(), c.Public(), 1, dataDig)
	ot6cBytes, err := record.EncodeOfferTerms(ot6c)
	if err != nil {
		panic(err)
	}
	ot6cDig := record.OfferTermsDigest(ot6cBytes)

	gHA := standingGrant(b, "gHA", h, bH.Digest(), a.Public(), item, termsDig, "analyst", 1, [][32]byte{dataDig})
	gAB := standingGrant(b, "gAB", a, bA.Digest(), bb.Public(), item, termsDig, "reviewer", 1, [][32]byte{dataDig})
	gAC := standingGrant(b, "gAC", a, bA.Digest(), c.Public(), item, termsDig, "reviewer", 1, [][32]byte{dataDig})

	origin := sign(h, record.Header{
		V: 1, Type: record.TypeOrigin, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
	}, &record.OriginBody{Salt: b.Salt("r0", "body"), Terms: terms})
	originDig := origin.Digest()

	offer1 := sign(h, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Prev: [][32]byte{originDig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: originDig, OfferPrior: h.Public(), OfferReceiver: a.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r1", "body"), Stage: 0, Role: "analyst",
		OfferTerms: &ot1, Grants: [][32]byte{gHA.Digest()},
	})
	offer1Dig := offer1.Digest()
	checking := byte(1)
	acc3 := sign(a, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: a.Public(), Binding: bA.Digest(), Prev: [][32]byte{offer1Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offer1Dig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r3", "body"), Role: "analyst",
		Conditions: acceptCondV1(),
		Permission: record.Permission{Source: 1, Grants: [][32]byte{gHA.Digest()}},
		Claim:      claimFor("analyst"),
		OfferTerms: &ot1Dig, Checking: &checking,
	})
	acc3Dig := acc3.Digest()

	// r6: A offers to B. r6c: a second instance of A's key (reusing A's seed),
	// with a declared history omitting r6, offers to C.
	offer6 := sign(a, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: a.Public(), Binding: bA.Digest(), Prev: [][32]byte{acc3Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: acc3Dig, OfferPrior: a.Public(), OfferReceiver: bb.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r6", "body"), Stage: 1, Role: "reviewer",
		OfferTerms: &ot6, Grants: [][32]byte{gAB.Digest()},
	})
	offer6Dig := offer6.Digest()

	offer6c := sign(a, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: a.Public(), Binding: bA.Digest(), Prev: [][32]byte{acc3Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: acc3Dig, OfferPrior: a.Public(), OfferReceiver: c.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r6c", "body"), Stage: 1, Role: "reviewer",
		OfferTerms: &ot6c, Grants: [][32]byte{gAC.Digest()},
	})
	offer6cDig := offer6c.Digest()

	acc8 := sign(bb, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: bb.Public(), Binding: bB.Digest(), Prev: [][32]byte{offer6Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offer6Dig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r8", "body"), Role: "reviewer",
		Conditions: acceptCondV1(),
		Permission: record.Permission{Source: 1, Grants: [][32]byte{gAB.Digest()}},
		Claim:      claimFor("reviewer"),
		OfferTerms: &ot6Dig, Checking: &checking,
	})
	acc8Dig := acc8.Digest()

	acc8c := sign(c, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: c.Public(), Binding: bC.Digest(), Prev: [][32]byte{offer6cDig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offer6cDig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r8c", "body"), Role: "reviewer",
		Conditions: acceptCondV1(),
		Permission: record.Permission{Source: 1, Grants: [][32]byte{gAC.Digest()}},
		Claim:      claimFor("reviewer"),
		OfferTerms: &ot6cDig, Checking: &checking,
	})

	resultMat := b.Material("r11", "result", []byte("result"))
	completion11 := sign(bb, record.Header{
		V: 1, Type: record.TypeCompletion, Item: item, Terms: termsDig,
		Signer: bb.Public(), Binding: bB.Digest(), Prev: [][32]byte{acc8Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, Basis: acc8Dig,
	}, &record.CompletionBody{
		Salt: b.Salt("r11", "body"), Result: resultMat, Criteria: []string{"c1"},
	})

	standing := []*record.Record{bH, bA, bB, bC, gHA, gAB, gAC}
	xRecs := append(append([]*record.Record{}, standing...), origin, offer1, acc3, offer6, acc8, completion11)
	yRecs := append(append([]*record.Record{}, standing...), origin, offer1, acc3, offer6c, acc8c)
	merged := append(append([]*record.Record{}, standing...), origin, offer1, acc3, offer6, acc8, completion11, offer6c, acc8c)

	// Reader X steps.
	b.putBundle("readers/X/unexchanged/bundle", xRecs, nil)
	b.putTrust("readers/X/unexchanged/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "X", step: "unexchanged", report: "X-unexchanged.json", exit: 0})

	b.putBundle("readers/Y/unexchanged/bundle", yRecs, nil)
	b.putTrust("readers/Y/unexchanged/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "Y", step: "unexchanged", report: "Y-unexchanged.json", exit: 0})

	b.putBundle("readers/X/exchanged/bundle", xRecs, nil)
	b.putTrust("readers/X/exchanged/trust", trustConfig{})
	b.addCase(expectedSpec{
		reader: "X", step: "exchanged", report: "X-exchanged.json",
		peerReport: "Y-unexchanged.json", exchanged: true, exit: 3,
	})

	b.putBundle("readers/Y/exchanged/bundle", yRecs, nil)
	b.putTrust("readers/Y/exchanged/trust", trustConfig{})
	b.addCase(expectedSpec{
		reader: "Y", step: "exchanged", report: "Y-exchanged.json",
		peerReport: "X-unexchanged.json", exchanged: true, exit: 3,
	})

	b.putBundle("readers/X/exchanged-alone/bundle", xRecs, nil)
	b.putTrust("readers/X/exchanged-alone/trust", trustConfig{})
	b.addCase(expectedSpec{
		reader: "X", step: "exchanged-alone", report: "X-exchanged-alone.json",
		exchanged: true, exit: 1,
	})

	// Merged bundles: identical evidence for X' and Y'. Base reports are
	// frozen so each reader can compare with -c the other's base report.
	b.putBundle("readers/X/merged-base/bundle", merged, nil)
	b.putTrust("readers/X/merged-base/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "X", step: "merged-base", report: "X-merged-base.json", exit: 3})

	b.putBundle("readers/Y/merged-base/bundle", merged, nil)
	b.putTrust("readers/Y/merged-base/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "Y", step: "merged-base", report: "Y-merged-base.json", exit: 3})

	b.putBundle("readers/X/merged/bundle", merged, nil)
	b.putTrust("readers/X/merged/trust", trustConfig{})
	b.addCase(expectedSpec{
		reader: "X", step: "merged", report: "X-merged.json",
		peerReport: "Y-merged-base.json", exchanged: true, exit: 3,
	})

	b.putBundle("readers/Y/merged/bundle", merged, nil)
	b.putTrust("readers/Y/merged/trust", trustConfig{})
	b.addCase(expectedSpec{
		reader: "Y", step: "merged", report: "Y-merged.json",
		peerReport: "X-merged-base.json", exchanged: true, exit: 3,
	})

	b.setReadme(`f006-conflicting-acceptance

Blueprint: bp 4.2 competing acceptance branches (DESIGN.md 6.4(c), 8.2 f006).

History (one item "task-6"), all G1 no-roster with compliant agreeing offer
terms, H/A/B/C bindings and own standing grants:
  r0 origin by H.
  r1 offer H->A stage 0 analyst, citing r0; H's grant gHA cited by r1 and r3.
  r3 A accepts r1.
  r6 offer A->B stage 1 reviewer, citing r3; A's grant gAB cited by r6/r8.
  r8 B accepts r6.
  r11 B completes r8, result material "result" of label r11.
  r6c a second instance of A's key (same seed from D("taskchain/v1/
      fixture-seed", fixture, 0x00, "A")), its declared history omitting r6,
      offers to C at stage 1 reviewer, citing r3; A's grant gAC cited by
      r6c/r8c. Its history contains only r0, r1, r3 and standing records.
  r8c C accepts r6c.

Trust is equal (empty) in every reader bundle.

Record labels and salts (8.1):
  bH body; bA body; bB body; bC body;
  gHA body; gAB body; gAC body;
  r0 body, terms; r1 body, offer-terms; r3 body;
  r6 body, offer-terms; r8 body; r11 body, material:result;
  r6c body, offer-terms; r8c body;
  r1 material:disc; r1 material:data.

Reader bundles and frozen cases:
  X/unexchanged  X holds r0,r1,r3,r6,r8,r11; Y holds r0,r1,r3,r6c,r8c.
                 Both Accepted, M-7 deferred, exit 0.
  Y/unexchanged
  X/exchanged    X checked with -c expected/Y-unexchanged.json --exchanged:
                 r3 Accepted, r8 Pending (M-7/outside-common), r11
                 undetermined; alignment M-7/position-differs -> exit 3.
  Y/exchanged    symmetric, -c expected/X-unexchanged.json --exchanged.
  X/exchanged-alone  X with --exchanged alone: M-7/report-missing; r3 and r8
                 Pending, r6 and r11 undetermined; assignee H; exit 1.
  X/merged-base, Y/merged-base  both hold the merged records; base reports.
  X/merged       merged evidence with -c expected/Y-merged-base.json
  Y/merged       --exchanged: common prefix all, M-7 passes, r8 and r8c are
                 Mismatch by 6.4(c), r3 Accepted, both candidates and B's
                 completed branch kept; exit 3.
`)
}
