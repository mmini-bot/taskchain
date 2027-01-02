package fixture

import "github.com/mmini-bot/taskchain/internal/record"

// buildF142 builds f142-v042-keyed-job-no-roster: the keyed G1 job of V42
// with no roster. P signs the origin (terms with envelope, policy p1) and a
// standing grant g1 to Q's key; r1 is P's offer to Q carrying offer terms and
// citing g1; r3 is Q's acceptance with its claim record. Reader P at step 4
// and reader Q at step 3 both hold r0, g1, r1 and r3; trust pins p1 and holds
// the bindings bP and bQ. r3 is Accepted, assignee Q, owner P; exit 0.
func buildF142(b *Builder) {
	const item = "task-142"
	p := b.Key("P")
	q := b.Key("Q")
	bP := b.binding(p, "bP", "P")
	bQ := b.binding(q, "bQ", "Q")
	policyDigest := b.PolicyDigest("p1")
	policy := []record.Policy{{ID: "p1", Version: 1, Digest: policyDigest}}
	discMat := b.Material("r1", "disc", []byte("disclosure material"))
	dataDig := b.Material("r1", "data", []byte("exposed data"))

	clock := "day"
	effort := record.Effort{Amount: 120, Unit: 1, IncludesChecking: 1}
	timeLimit := record.TimeLimit{Kind: 2, Clock: &clock, Value: "1"}
	loss := []byte("zero")

	stages := []record.Stage{{Role: "analyst", Conditions: condV1(), Floor: 1}}
	terms := g1Terms(b, "r0", item, stages, nil, policy, discMat)
	terms.Envelope.Limits = record.Limits{
		Effort:     effort,
		Time:       timeLimit,
		Disclosure: []record.Disclosure{{Material: discMat, Level: 0}},
		Loss:       loss,
	}
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		panic(err)
	}
	termsDig := record.TermsDigest(termsBytes)

	ot := offerTerms(b, "r1", "analyst", nil, discMat, p.Public(), q.Public(), 0, dataDig)
	ot.Limits = record.Limits{
		Effort:     effort,
		Time:       timeLimit,
		Disclosure: []record.Disclosure{{Material: discMat, Level: 0, Keys: [][32]byte{p.Public(), q.Public()}}},
		Loss:       loss,
	}
	otBytes, err := record.EncodeOfferTerms(ot)
	if err != nil {
		panic(err)
	}
	otDig := record.OfferTermsDigest(otBytes)

	role := "analyst"
	lvl := byte(0)
	g1 := sign(p, record.Header{
		V: 1, Type: record.TypeGrant, Item: item, Terms: termsDig,
		Signer: p.Public(), Binding: bP.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
		Grantee: q.Public(), GrantCount: 3, Revocation: 1,
		Lifetime: record.Lifetime{Kind: 0},
	}, &record.GrantBody{
		Salt: b.Salt("g1", "body"),
		Scope: record.Scope{
			Item: item, Terms: termsDig,
			Acts: []record.GrantAct{{Act: 1, Role: &role}, {Act: 2, Level: &lvl}},
			Data: [][32]byte{dataDig},
		},
	})
	g1Dig := g1.Digest()

	origin := sign(p, record.Header{
		V: 1, Type: record.TypeOrigin, Item: item, Terms: termsDig,
		Signer: p.Public(), Binding: bP.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
		Policies: policy,
	}, &record.OriginBody{Salt: b.Salt("r0", "body"), Terms: terms})
	originDig := origin.Digest()

	offer := sign(p, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: p.Public(), Binding: bP.Digest(), Prev: [][32]byte{originDig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: originDig, OfferPrior: p.Public(), OfferReceiver: q.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r1", "body"), Stage: 0, Role: "analyst",
		OfferTerms: &ot, Grants: [][32]byte{g1Dig},
	})
	offerDig := offer.Digest()

	checking := byte(1)
	acc := sign(q, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: q.Public(), Binding: bQ.Digest(), Prev: [][32]byte{offerDig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offerDig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r3", "body"), Role: "analyst",
		Conditions: acceptCondV1(),
		Permission: record.Permission{Source: 1, Grants: [][32]byte{g1Dig}},
		Claim:      claimFor("analyst"),
		OfferTerms: &otDig, Checking: &checking,
	})

	recs := []*record.Record{bP, bQ, g1, origin, offer, acc}
	tcfg := trustConfig{
		Pins: []trustPin{{Digest: policyDigest, ID: "p1", Version: 1}},
	}
	b.putBundle("readers/P/4/bundle", recs, nil)
	b.putTrust("readers/P/4/trust", tcfg)
	b.addCase(expectedSpec{reader: "P", step: "4", report: "P-4.json", exit: 0})

	b.putBundle("readers/Q/3/bundle", recs, nil)
	b.putTrust("readers/Q/3/trust", tcfg)
	b.addCase(expectedSpec{reader: "Q", step: "3", report: "Q-3.json", exit: 0})

	b.setReadme(`f142-v042-keyed-job-no-roster

Blueprint: V42 (bp26 5.4; bp212 2.5.5, 5.3 case 2): a keyed job at G1 with
no roster. P (human) and Q (agent) hold self-generated keys; there is no
organisation or task roster.

History (one item "task-142", G1 no-roster, stage 0 "analyst", exposed data
L0, bindings bP and bQ, pinned policy p1 version 1):
  r0 origin by P; terms G1 with envelope and policy p1; no roster.
  g1 P's standing grant to Q's key: source zero (P's own data at L0), no
     lifetime; scope accept role analyst and read data at L0 over the exposed
     data digest of r1.
  r1 offer P->Q (basis r0), stage 0 analyst, offer terms with compliant
     declarations and agreeing limits (effort two hours, time one day on the
     named clock "day", disclosure L0 to P and Q, zero loss), exposed data L0;
     cites standing grant g1.
  r3 Q accepts r1 with its claim record; permission source issuer grant (g1),
     grants [g1]; cites the offer terms digest with checking 1.

Trust: policies.json pins p1 (digest D("taskchain/v1/fixture-policy",
fixture, 0x00, "p1"), version 1); bindings bP and bQ are held with the
records in every bundle. Policy p1 digest is pinned in trust.

Record labels and salts (8.1):
  bP body; bQ body; g1 body; r0 body, terms; r1 body, offer-terms;
  r1 material:disc; r1 material:data; r3 body.

Readers/steps:
  P/4  check readers/P/4/bundle -t readers/P/4/trust  (r3 Accepted, assignee Q,
       owner P; exit 0)
  Q/3  check readers/Q/3/bundle -t readers/Q/3/trust  (r3 Accepted, assignee Q,
       owner P; exit 0)
`)
}
