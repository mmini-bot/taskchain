package fixture

import "github.com/mmini-bot/taskchain/internal/record"

// buildF008 builds f008-single-refusal: H's standing grant g1 and a single
// refusal g2 of A's stage-0 acceptance, both in r1's history; r1 cites g1.
// A accepts (r2): M-5 fails although g1 stands; Rejected; assignee H; exit 2.
// Offer and acceptance citing only g2: no positive grant; Rejected; exit 2.
// g2 targeting key C instead: Accepted; exit 0.
func buildF008(b *Builder) {
	const item = "task-8"
	h := b.Key("H")
	a := b.Key("A")
	c := b.Key("C")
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

	mkGrant := func(label string, count byte, grantee [32]byte, targetKey [32]byte) *record.Record {
		hdr := record.Header{
			V: 1, Type: record.TypeGrant, Item: item, Terms: termsDig,
			Signer: h.Public(), Binding: bH.Digest(), Roster: record.Roster{Kind: 0},
			HLevel: 1, BLevel: 1,
			Grantee: grantee, GrantCount: count, Revocation: 1,
			Lifetime: record.Lifetime{Kind: 0},
		}
		gb := &record.GrantBody{
			Salt: b.Salt(label, "body"),
			Scope: record.Scope{
				Item: item, Terms: termsDig,
				Acts: []record.GrantAct{{Act: 1, Role: &role}, {Act: 2, Level: &lvl}},
				Data: [][32]byte{dataDig},
			},
		}
		if count == 2 {
			gb.Target = &record.Target{
				Item: item, Terms: termsDig, Stage: 0, Act: 1, Key: targetKey,
			}
		}
		return sign(h, hdr, gb)
	}
	g1 := mkGrant("g1", 3, a.Public(), [32]byte{})
	g2a := mkGrant("g2a", 2, a.Public(), a.Public())
	g2c := mkGrant("g2c", 2, c.Public(), c.Public())

	origin := sign(h, record.Header{
		V: 1, Type: record.TypeOrigin, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
	}, &record.OriginBody{Salt: b.Salt("r0", "body"), Terms: terms})
	originDig := origin.Digest()

	mkPair := func(label string, grants [][32]byte, prev [][32]byte) (*record.Record, *record.Record) {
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
			OfferTerms: &ot, Grants: grants,
		})
		accLabel := "r2" + label[2:]
		checking := byte(1)
		acc := sign(a, record.Header{
			V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
			Signer: a.Public(), Binding: bA.Digest(), Prev: [][32]byte{offer.Digest()},
			Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offer.Digest(),
		}, &record.AcceptanceBody{
			Salt: b.Salt(accLabel, "body"), Role: "analyst",
			Conditions: acceptCondV1(),
			Permission: record.Permission{Source: 1, Grants: grants},
			Claim:      claimFor("analyst"),
			OfferTerms: &otDig, Checking: &checking,
		})
		return offer, acc
	}

	// Variant 1: g1 stands, g2a bars A's stage-0 acceptance; both in r1a's history.
	offerA, accA := mkPair("r1a", [][32]byte{g1.Digest()}, [][32]byte{originDig, g2a.Digest()})
	base := []*record.Record{bH, bA, g1, g2a, origin, offerA, accA}
	b.putBundle("readers/H/1/bundle", base, nil)
	b.putTrust("readers/H/1/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "H", step: "1", report: "H-1.json", exit: 2})

	// Variant 2: offer and acceptance cite only g2a; no positive grant.
	offerB, accB := mkPair("r1b", [][32]byte{g2a.Digest()}, [][32]byte{originDig})
	onlyG2 := []*record.Record{bH, bA, g2a, origin, offerB, accB}
	b.putBundle("readers/H/2/bundle", onlyG2, nil)
	b.putTrust("readers/H/2/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "H", step: "2", report: "H-2.json", exit: 2})

	// Variant 3: g2c targets key C instead of A; g1 still stands -> Accepted.
	offerC, accC := mkPair("r1c", [][32]byte{g1.Digest()}, [][32]byte{originDig, g2c.Digest()})
	targetC := []*record.Record{bH, bA, g1, g2c, origin, offerC, accC}
	b.putBundle("readers/H/3/bundle", targetC, nil)
	b.putTrust("readers/H/3/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "H", step: "3", report: "H-3.json", exit: 0})

	b.setReadme(`f008-single-refusal

Blueprint: M2 single refusal of a target act (V69 analogue; DESIGN.md 5.2, 8.2).

Shared evidence (item "task-8", G1 no-roster, stage 0 "analyst", exposed data
L1, bindings bH and bA, keys H, A and C):
  g1 H's standing grant (count 3) to A for analyst accept-role and read L1.
  g2a H's single refusal (count 2) targeting A's stage-0 acceptance.
  g2c H's single refusal (count 2) targeting key C's stage-0 acceptance.
  r0 origin by H.

Variant 1 (reader H/1):
  r1a offer H->A citing g1, its previous set also holding g2a; r2a A accepts
  r1a citing g1. g2a is in r2a's history and bars exactly its target A even
  though g1 stands: M-5 fails (single refusal); Rejected; assignee H; exit 2.

Variant 2 (reader H/2):
  r1b offer H->A citing only g2a; r2b A accepts citing only g2a. g2a is not a
  positive grant: M-5 fails (no positive grant); Rejected; assignee H; exit 2.

Variant 3 (reader H/3):
  r1c offer H->A citing g1, its previous set also holding g2c; r2c A accepts
  citing g1. g2c targets key C, not A, so it does not bar A: Accepted;
  assignee A; exit 0.

Record labels and salts (8.1):
  bH body; bA body; g1 body; g2a body; g2c body; r0 body, terms;
  r1a body, offer-terms; r2a body; r1b body, offer-terms; r2b body;
  r1c body, offer-terms; r2c body;
  r1 material:disc; r1 material:data.

Readers/steps:
  H/1  g1 + g2a in r1a history; Rejected, assignee H; exit 2.
  H/2  only g2a cited; Rejected, assignee H; exit 2.
  H/3  g2c targets C; Accepted, assignee A; exit 0.
`)
}
