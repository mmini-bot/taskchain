package fixture

import "github.com/mmini-bot/taskchain/internal/record"

// buildF007 builds f007-single-use: H's single allow g1 to A for stage 0.
// r1 offer H->A citing g1; A refuses (r2): nothing used. r3 offer citing g1;
// A accepts (r4): Accepted, g1 used; exit 0. Variant X: a second instance of
// H's key, its history omitting r3 and r4, offers r5 citing g1; A's acceptance
// r6 holds r4: M-2 and M-5 fail, Rejected, assignee A; exit 2. Variant Y: r6
// does not hold r4: unordered uses on a fork, both Mismatch; exit 3.
func buildF007(b *Builder) {
	const item = "task-7"
	h := b.Key("H")
	a := b.Key("A")
	bH := b.binding(h, "bH", "H")
	bA := b.binding(a, "bA", "A")
	discMat := b.Material("r1", "disc", []byte("disclosure material"))
	dataDig := b.Material("r1", "data", []byte("exposed data"))
	stages := []record.Stage{{Role: "analyst", Conditions: condV1(), Floor: 1}}
	terms := g1Terms(b, "r0", item, stages, nil, nil, discMat)
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		panic(err)
	}
	termsDig := record.TermsDigest(termsBytes)

	role := "analyst"
	lvl := byte(1)
	g1 := sign(h, record.Header{
		V: 1, Type: record.TypeGrant, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
		Grantee: a.Public(), GrantCount: 1, Revocation: 1,
		Lifetime: record.Lifetime{Kind: 0},
	}, &record.GrantBody{
		Salt: b.Salt("g1", "body"),
		Scope: record.Scope{
			Item: item, Terms: termsDig,
			Acts: []record.GrantAct{{Act: 1, Role: &role}, {Act: 2, Level: &lvl}},
			Data: [][32]byte{dataDig},
		},
		Target: &record.Target{
			Item: item, Terms: termsDig, Stage: 0, Act: 1, Key: a.Public(),
		},
	})
	g1Dig := g1.Digest()

	origin := sign(h, record.Header{
		V: 1, Type: record.TypeOrigin, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
	}, &record.OriginBody{Salt: b.Salt("r0", "body"), Terms: terms})
	originDig := origin.Digest()

	mkOffer := func(label string, prev [][32]byte) (*record.Record, [32]byte) {
		ot := offerTerms(b, label, "analyst", nil, discMat, h.Public(), a.Public(), 1, dataDig)
		otBytes, err := record.EncodeOfferTerms(ot)
		if err != nil {
			panic(err)
		}
		otDig := record.OfferTermsDigest(otBytes)
		offer := sign(h, record.Header{
			V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
			Signer: h.Public(), Binding: bH.Digest(), Prev: prev,
			Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
			OfferKind: 1, OfferBasis: originDig, OfferPrior: h.Public(), OfferReceiver: a.Public(),
		}, &record.OfferBody{
			Salt: b.Salt(label, "body"), Stage: 0, Role: "analyst",
			OfferTerms: &ot, Grants: [][32]byte{g1Dig},
		})
		return offer, otDig
	}
	mkAccept := func(label string, offer *record.Record, otDig [32]byte, prev [][32]byte) *record.Record {
		offerDig := offer.Digest()
		checking := byte(1)
		return sign(a, record.Header{
			V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
			Signer: a.Public(), Binding: bA.Digest(), Prev: prev,
			Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offerDig,
		}, &record.AcceptanceBody{
			Salt: b.Salt(label, "body"), Role: "analyst",
			Conditions: acceptCondV1(),
			Permission: record.Permission{Source: 1, Grants: [][32]byte{g1Dig}},
			Claim:      claimFor("analyst"),
			OfferTerms: &otDig, Checking: &checking,
		})
	}

	offer1, _ := mkOffer("r1", [][32]byte{originDig})
	refusal := sign(a, record.Header{
		V: 1, Type: record.TypeRefusal, Item: item, Terms: termsDig,
		Signer: a.Public(), Binding: bA.Digest(), Prev: [][32]byte{offer1.Digest()},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferDigest: offer1.Digest(),
	}, &record.ReasonBody{Salt: b.Salt("r2", "body"), Reason: []byte("no")})

	offer3, ot3Dig := mkOffer("r3", [][32]byte{originDig})
	acc4 := mkAccept("r4", offer3, ot3Dig, [][32]byte{offer3.Digest()})

	// Second instance of H's key: its history omits r3 and r4.
	offer5, ot5Dig := mkOffer("r5", [][32]byte{originDig})
	acc6x := mkAccept("r6x", offer5, ot5Dig, [][32]byte{offer5.Digest(), acc4.Digest()})
	acc6y := mkAccept("r6y", offer5, ot5Dig, [][32]byte{offer5.Digest()})

	base := []*record.Record{bH, bA, g1, origin, offer1, refusal, offer3, acc4}
	b.putBundle("readers/H/1/bundle", base, nil)
	b.putTrust("readers/H/1/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "H", step: "1", report: "H-1.json", exit: 0})

	xRecs := append(append([]*record.Record{}, base...), offer5, acc6x)
	b.putBundle("readers/H/X/bundle", xRecs, nil)
	b.putTrust("readers/H/X/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "H", step: "X", report: "H-X.json", exit: 2})

	yRecs := append(append([]*record.Record{}, base...), offer5, acc6y)
	b.putBundle("readers/H/Y/bundle", yRecs, nil)
	b.putTrust("readers/H/Y/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "H", step: "Y", report: "H-Y.json", exit: 3})

	b.setReadme(`f007-single-use

Blueprint: M2 single-use grant consumption (V68 analogue; DESIGN.md 5.2, 8.2).

History (one item "task-7", G1 no-roster, terms with envelope and stage 0
"analyst", exposed data L1, bindings bH and bA):
  g1 H's single allow to A (count 1) for stage 0, act accept-role, key A;
     scope accept analyst + read level 1 over data; source zero; no lifetime.
  r0 origin by H.
  r1 offer H->A stage 0 analyst citing r0 and g1.
  r2 A refuses r1: the offer citation of g1 is non-counting, nothing used.
  r3 offer H->A citing r0 and g1.
  r4 A accepts r3 citing g1: Accepted, g1 used; assignee A; exit 0.
Variant X (reader H/X): the bundle also holds r5 and r6x:
  r5 a second instance of H's key (same seed) offers H->A citing g1, its
     declared history omitting r3 and r4 (prev [r0]).
  r6x A accepts r5 citing g1 and its previous set holds r4: r6x's history
     contains r4's use of g1, so M-2 and M-5 fail; Rejected, assignee A;
     exit 2.
Variant Y (reader H/Y): the bundle holds r5 and r6y:
  r6y A accepts r5 citing g1 without r4 in its history; r4 and r6y are
     unordered uses of g1 on a fork: both Mismatch; exit 3.

Record labels and salts (8.1):
  bH body; bA body; g1 body; r0 body, terms;
  r1 body, offer-terms; r2 body; r3 body, offer-terms; r4 body;
  r5 body, offer-terms; r6x body; r6y body;
  r1 material:disc; r1 material:data.

Readers/steps:
  H/1  base history; r4 Accepted, assignee A; exit 0.
  H/X  base plus r5 and r6x; r6x Rejected (M-2 and M-5 fail), assignee A; exit 2.
  H/Y  base plus r5 and r6y; r4 and r6y Mismatch (unordered single uses); exit 3.
`)
}
