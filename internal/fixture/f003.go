package fixture

import "github.com/mmini-bot/taskchain/internal/record"

// buildF003 builds f003-v55-receipt: an origin and an unanswered offer with
// two receipt files and a deletion notice in the bundle.
func buildF003(b *Builder) {
	const item = "task-3"
	h := b.Key("H")
	a := b.Key("A")
	bH := b.binding(h, "bH", "H")
	bA := b.binding(a, "bA", "A")
	discMat := b.Material("r1", "disc", []byte("disclosure material"))
	dataDig := b.Material("r1", "data", []byte("exposed data"))

	stages := []record.Stage{{Role: "analyst", Conditions: condV1(), Floor: 1}}
	terms := g1Terms(b, "r0", item, stages, nil, nil, discMat, h.Public(), a.Public())
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		panic(err)
	}
	termsDig := record.TermsDigest(termsBytes)
	ot := offerTerms(b, "r1", "analyst", nil, discMat, h.Public(), a.Public(), 1, dataDig)

	origin := sign(h, record.Header{
		V: 1, Type: record.TypeOrigin, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
	}, &record.OriginBody{Salt: b.Salt("r0", "body"), Terms: terms})
	originDig := origin.Digest()

	offer := sign(h, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: bH.Digest(), Prev: [][32]byte{originDig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: originDig, OfferPrior: h.Public(), OfferReceiver: a.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r1", "body"), Stage: 0, Role: "analyst", OfferTerms: &ot,
	})

	recs := []*record.Record{bH, bA, origin, offer}
	extra := map[string][]byte{
		"receipts/accepted":  []byte("accepted\n"),
		"receipts/processed": []byte("processed\n"),
		"notices/deletion":   []byte("deletion notice\n"),
	}
	b.putBundle("readers/H/1/bundle", recs, extra)
	b.putTrust("readers/H/1/trust", trustConfig{})
	b.addCase(expectedSpec{reader: "H", step: "1", report: "H-1.json", exit: 0})

	b.setReadme(`f003-v55-receipt

Blueprint: bp 5.2 / Q4 receipt names; DESIGN.md 2.4 Rule 2 and 7.1 (receipts
and notices are not records).

History (one item "task-3"):
  r0 origin by H, G1 no-roster terms with envelope.
  r1 offer H->A at stage 0 "analyst", citing r0.
  bH, bA binding statements.
  Bundle non-record files, ignored and listed:
    receipts/accepted
    receipts/processed
    notices/deletion

The offer is awaiting A's answer: state "offered", exit 0.

Record labels and salts (8.1):
  bH body; bA body; r0 body, terms; r1 body, offer-terms;
  r1 material:disc; r1 material:data.

Readers/steps:
  H/1  check readers/H/1/bundle -t readers/H/1/trust  (exit 0)
`)
}
