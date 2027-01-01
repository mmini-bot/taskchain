package fixture

import "github.com/mmini-bot/taskchain/internal/record"

// buildF005 builds f005-two-readers: two items read by readers R and S.
// Item X exposes L2 (M-5 fails, M-8 unknown -> Rejected); item Y's acceptance
// body is withheld (M-3 passes; M-1 offer-terms digest, M-4 and M-5 unknown ->
// Pending). Both readers hold identical evidence and must give identical
// reports; exit 2.
func buildF005(b *Builder) {
	h := b.Key("H")
	a := b.Key("A")
	bH := b.binding(h, "bH", "H")
	bA := b.binding(a, "bA", "A")

	mk := func(prefix, item string, exposedLevel byte) []*record.Record {
		discMat := b.Material(prefix+"1", "disc", []byte("disclosure material"))
		dataDig := b.Material(prefix+"1", "data", []byte("exposed data"))
		stages := []record.Stage{{Role: "analyst", Conditions: condV1(), Floor: 1}}
		terms := g1Terms(b, prefix+"0", item, stages, nil, nil, discMat)
		termsBytes, err := record.EncodeTerms(terms)
		if err != nil {
			panic(err)
		}
		termsDig := record.TermsDigest(termsBytes)
		ot := offerTerms(b, prefix+"1", "analyst", nil, discMat, h.Public(), a.Public(), exposedLevel, dataDig)
		otBytes, err := record.EncodeOfferTerms(ot)
		if err != nil {
			panic(err)
		}
		otDig := record.OfferTermsDigest(otBytes)
		grant := standingGrant(b, prefix+"G", h, bH.Digest(), a.Public(), item, termsDig, "analyst", 1, [][32]byte{dataDig})

		origin := sign(h, record.Header{
			V: 1, Type: record.TypeOrigin, Item: item, Terms: termsDig,
			Signer: h.Public(), Binding: bH.Digest(), Roster: record.Roster{Kind: 0},
			HLevel: 1, BLevel: 1,
		}, &record.OriginBody{Salt: b.Salt(prefix+"0", "body"), Terms: terms})
		originDig := origin.Digest()
		offer := sign(h, record.Header{
			V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
			Signer: h.Public(), Binding: bH.Digest(), Prev: [][32]byte{originDig},
			Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
			OfferKind: 1, OfferBasis: originDig, OfferPrior: h.Public(), OfferReceiver: a.Public(),
		}, &record.OfferBody{
			Salt: b.Salt(prefix+"1", "body"), Stage: 0, Role: "analyst",
			OfferTerms: &ot, Grants: [][32]byte{grant.Digest()},
		})
		offerDig := offer.Digest()
		checking := byte(1)
		accHeader := record.Header{
			V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
			Signer: a.Public(), Binding: bA.Digest(), Prev: [][32]byte{offerDig},
			Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offerDig,
		}
		accBody := &record.AcceptanceBody{
			Salt: b.Salt(prefix+"3", "body"), Role: "analyst",
			Conditions: acceptCondV1(),
			Permission: record.Permission{Source: 1, Grants: [][32]byte{grant.Digest()}},
			Claim:      claimFor("analyst"),
			OfferTerms: &otDig, Checking: &checking,
		}
		acc := sign(a, accHeader, accBody)
		if prefix == "y" {
			// Withhold the acceptance body; header and signature stay valid.
			acc = sign(a, acc.Header, nil)
		}
		return []*record.Record{bH, bA, grant, origin, offer, acc}
	}

	xRecs := mk("x", "X", 2)
	yRecs := mk("y", "Y", 1)
	// Both readers hold both items (deduplicate shared bindings by digest).
	byDigest := map[[32]byte]*record.Record{}
	for _, r := range append(append([]*record.Record{}, xRecs...), yRecs...) {
		byDigest[r.Digest()] = r
	}
	var all []*record.Record
	for _, r := range byDigest {
		all = append(all, r)
	}
	for _, reader := range []string{"R", "S"} {
		rel := "readers/" + reader + "/1"
		b.putBundle(rel+"/bundle", all, nil)
		b.putTrust(rel+"/trust", trustConfig{})
		b.addCase(expectedSpec{reader: reader, step: "1", report: reader + "-1.json", exit: 2})
	}

	b.setReadme(`f005-two-readers

Blueprint: bp 4.2 / 3.3 L2 exposure; DESIGN.md 8.2 f005.

History: two items in one bundle, read identically by readers R and S.
  Item X (prefix x; label x0 origin, x1 offer, x3 acceptance, xG grant):
    G1 no-roster origin/offer/acceptance like f004, but offer-terms exposed
    data is level L2. M-5 fails (M-5/exposed-level); M-8 is unknown
    (M-8/grade-evidence-missing: L2 needs G3 or anchored G2, no assertion or
    roster evidence is held); precedence -> Rejected.
  Item Y (prefix y; label y0 origin, y1 offer, y3 acceptance, yG grant):
    offer-terms exposed data is L1, but the acceptance body is withheld
    (the record file carries header and signature with a zero-length body).
    M-3 passes; M-1 (offer-terms digest), M-4 and M-5 are unknown -> Pending.
  bH, bA are binding statements.

Record labels and salts (8.1):
  bH body; bA body;
  x0 body, terms; x1 body, offer-terms; x3 body; xG body;
  x1 material:disc; x1 material:data;
  y0 body, terms; y1 body, offer-terms; y3 body; yG body;
  y1 material:disc; y1 material:data.
  (y3's body is built with the derived salt and digest, then omitted from the
  record file.)

Readers/steps:
  R/1, S/1  check readers/<name>/1/bundle -t readers/<name>/1/trust
  Both reports must be identical; exit 2.
`)
}
