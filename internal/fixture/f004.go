package fixture

import "github.com/mmini-bot/taskchain/internal/record"

// buildF004 builds f004-g1-transfer: the G1 no-roster transfer of bp 2.5.5.
func buildF004(b *Builder) {
	const item = "task-1"
	h := b.Key("H")
	a := b.Key("A")
	bH := b.binding(h, "bH", "H")
	bA := b.binding(a, "bA", "A")
	policyDigest := b.PolicyDigest("p1")
	discMat := b.Material("r1", "disc", []byte("disclosure material"))
	dataDig := b.Material("r1", "data", []byte("exposed data"))

	stages := []record.Stage{{Role: "analyst", Conditions: condV1(), Floor: 1}}
	policy := []record.Policy{{ID: "p1", Version: 1, Digest: policyDigest}}
	terms := g1Terms(b, "r0", item, stages, nil, policy, discMat, h.Public(), a.Public())
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		panic(err)
	}
	termsDig := record.TermsDigest(termsBytes)
	ot := offerTerms(b, "r1", "analyst", nil, discMat, h.Public(), a.Public(), 1, dataDig)
	otBytes, err := record.EncodeOfferTerms(ot)
	if err != nil {
		panic(err)
	}
	otDig := record.OfferTermsDigest(otBytes)

	grant := standingGrant(b, "g1", h, bH.Digest(), a.Public(), item, termsDig, "analyst", 1, [][32]byte{dataDig})

	origin := sign(h, record.Header{
		V: 1, Type: record.TypeOrigin, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
		Policies: []record.Policy{{ID: "p1", Version: 1, Digest: policyDigest}},
	}, &record.OriginBody{Salt: b.Salt("r0", "body"), Terms: terms})
	originDig := origin.Digest()

	offer := sign(h, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Prev: [][32]byte{originDig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: originDig, OfferPrior: h.Public(), OfferReceiver: a.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r1", "body"), Stage: 0, Role: "analyst",
		OfferTerms: &ot, Grants: [][32]byte{grant.Digest()},
	})
	offerDig := offer.Digest()

	checking := byte(1)
	acc := sign(a, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: a.Public(), Binding: bA.Digest(), Prev: [][32]byte{offerDig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offerDig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r3", "body"), Role: "analyst",
		Conditions: acceptCondV1(),
		Permission: record.Permission{Source: 1, Grants: [][32]byte{grant.Digest()}},
		Claim:      claimFor("analyst"),
		OfferTerms: &otDig, Checking: &checking,
	})

	recs := []*record.Record{bH, bA, grant, origin, offer, acc}
	b.putBundle("readers/H/1/bundle", recs, nil)
	b.putTrust("readers/H/1/trust", trustConfig{
		Pins: []trustPin{{Digest: policyDigest, ID: "p1", Version: 1}},
	})
	b.addCase(expectedSpec{reader: "H", step: "1", report: "H-1.json", exit: 0})

	b.setReadme(`f004-g1-transfer

Blueprint: bp 2.5.5 (G1 no-roster handover with the issuer's own standing
grant), inside the M1 scope of DESIGN.md section 9.

History (one item "task-1"):
  r0 origin by H, terms G1 with envelope and pinned policy p1.
  r1 offer H->A at stage 0 "analyst", citing r0; offer-terms compliant and
     agreeing with the terms; cites standing grant g1.
  r3 A accepts r1, citing g1 in both permission and offer-terms digest.
  g1 H's own standing grant to A (source zero: own), cited by r1 and r3,
     kept in the bundle as section 8.2 requires.
  bH, bA binding statements for H and A.

Exposed data digest is material "data" of label r1, level L1. Disclosure
material digest is material "disc" of label r1. Policy p1 digest derives from
D("taskchain/v1/fixture-policy", fixture, 0x00, "p1") and is pinned in trust.

Record labels and salts (8.1):
  bH body; bA body; g1 body; r0 body, terms; r1 body, offer-terms;
  r1 material:disc; r1 material:data; r3 body.

Readers/steps:
  H/1  check reads/H/1/bundle -t readers/H/1/trust  (exit 0, M-7 deferred)
`)
}
