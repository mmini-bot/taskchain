package fixture

import (
	"github.com/mmini-bot/taskchain/internal/keys"
	"github.com/mmini-bot/taskchain/internal/record"
)

// v53Core holds the shared G1 no-roster scaffold of the V53 variants.
type v53Core struct {
	item      string
	h, a      *keys.Key
	bH, bA    *record.Record
	discMat   [32]byte
	dataDig   [32]byte
	terms     record.Terms
	termsDig  [32]byte
	origin    *record.Record
	originDig [32]byte
	points    []record.Point
}

func newV53Core(b *Builder, item string, points []record.Point) *v53Core {
	c := &v53Core{
		item: item, h: b.Key("H"), a: b.Key("A"), points: points,
	}
	c.bH = b.binding(c.h, "bH", "H")
	c.bA = b.binding(c.a, "bA", "A")
	c.discMat = b.Material("r1", "disc", []byte("disclosure material"))
	c.dataDig = b.Material("r1", "data", []byte("exposed data"))
	stages := []record.Stage{{Role: "analyst", Conditions: condV1(), Floor: 1}}
	c.terms = g1Terms(b, "r0", item, stages, points, nil, c.discMat)
	termsBytes, err := record.EncodeTerms(c.terms)
	if err != nil {
		panic(err)
	}
	c.termsDig = record.TermsDigest(termsBytes)
	c.origin = sign(c.h, record.Header{
		V: 1, Type: record.TypeOrigin, Item: item, Terms: c.termsDig,
		Signer: c.h.Public(), Binding: c.bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
	}, &record.OriginBody{Salt: b.Salt("r0", "body"), Terms: c.terms})
	c.originDig = c.origin.Digest()
	return c
}

func (c *v53Core) offer(b *Builder, label string, prev [][32]byte, grants [][32]byte) (*record.Record, [32]byte) {
	ot := offerTerms(b, label, "analyst", c.points, c.discMat, c.h.Public(), c.a.Public(), 1, c.dataDig)
	otBytes, err := record.EncodeOfferTerms(ot)
	if err != nil {
		panic(err)
	}
	otDig := record.OfferTermsDigest(otBytes)
	offer := sign(c.h, record.Header{
		V: 1, Type: record.TypeOffer, Item: c.item, Terms: c.termsDig,
		Signer: c.h.Public(), Binding: c.bH.Digest(), Prev: prev,
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: c.originDig, OfferPrior: c.h.Public(), OfferReceiver: c.a.Public(),
	}, &record.OfferBody{
		Salt: b.Salt(label, "body"), Stage: 0, Role: "analyst",
		OfferTerms: &ot, Grants: grants,
	})
	return offer, otDig
}

func (c *v53Core) accept(b *Builder, label string, offer *record.Record, otDig [32]byte, prev [][32]byte, grants [][32]byte) *record.Record {
	checking := byte(1)
	return sign(c.a, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: c.item, Terms: c.termsDig,
		Signer: c.a.Public(), Binding: c.bA.Digest(), Prev: prev,
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offer.Digest(),
	}, &record.AcceptanceBody{
		Salt: b.Salt(label, "body"), Role: "analyst",
		Conditions: acceptCondV1(),
		Permission: record.Permission{Source: 1, Grants: grants},
		Claim:      claimFor("analyst"),
		OfferTerms: &otDig, Checking: &checking,
	})
}

func (c *v53Core) singleGrant(b *Builder) *record.Record {
	role := "analyst"
	lvl := byte(1)
	return sign(c.h, record.Header{
		V: 1, Type: record.TypeGrant, Item: c.item, Terms: c.termsDig,
		Signer: c.h.Public(), Binding: c.bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
		Grantee: c.a.Public(), GrantCount: 1, Revocation: 1,
		Lifetime: record.Lifetime{Kind: 0},
	}, &record.GrantBody{
		Salt: b.Salt("g1", "body"),
		Scope: record.Scope{
			Item: c.item, Terms: c.termsDig,
			Acts: []record.GrantAct{{Act: 1, Role: &role}, {Act: 2, Level: &lvl}},
			Data: [][32]byte{c.dataDig},
		},
		Target: &record.Target{
			Item: c.item, Terms: c.termsDig, Stage: 0, Act: 1, Key: c.a.Public(),
		},
	})
}

func (c *v53Core) putExit(b *Builder, reader, step string, recs []*record.Record, exit int) {
	rel := "readers/" + reader + "/" + step
	b.putBundle(rel+"/bundle", recs, nil)
	b.putTrust(rel+"/trust", trustConfig{})
	b.addCase(expectedSpec{reader: reader, step: step, report: reader + "-" + step + ".json", exit: exit})
}

// buildF153V53ChatLine: a chat-line permission is no signed authorisation;
// A's acceptance cites no grant and is Rejected (M-5 no positive grant).
func buildF153V53ChatLine(b *Builder) {
	const item = "task-153-chat-line"
	c := newV53Core(b, item, nil)
	offer, otDig := c.offer(b, "r1", [][32]byte{c.originDig}, nil)
	acc := c.accept(b, "r3", offer, otDig, [][32]byte{offer.Digest()}, nil)
	recs := []*record.Record{c.bH, c.bA, c.origin, offer, acc}
	c.putExit(b, "H", "4", recs, 2)
	c.putExit(b, "A", "3", recs, 2)
	b.setReadme(`f153-v053-single-use-chat-line

Blueprint: V53 (bp26 5.4; bp26 3.3.1 "Only a signed record counts; a
spoken, informal or forwarded line authorises nothing"): a chat-line
permission. A's acceptance r3 cites no signed authorisation (permission
source 1, no grants); r1 carries no grant either. M-5 fails with no
positive grant; r3 is Rejected and counts nothing; assignee H remains,
owner H. This fixture carries the whole tc1 history (no roster, G1).

History (one item "task-153-chat-line", G1 no-roster, stage 0 "analyst",
exposed data L1, bindings bH and bA):
  r0 origin by H (terms with envelope).
  r1 offer H->A stage 0 analyst citing r0; no grant.
  r3 A's acceptance of r1 citing the offer terms digest with checking 1,
     permission source 1 with no grants (the chat-line permission is no
     signed record).

Record labels and salts (8.1):
  bH body; bA body; r0 body, terms; r1 body, offer-terms; r3 body;
  r1 material:disc; r1 material:data.

Readers/steps:
  H/4  check readers/H/4/bundle -t readers/H/4/trust  (r3 Rejected, M-5
       no positive grant; assignee H, owner H; exit 2)
  A/3  check readers/A/3/bundle -t readers/A/3/trust  (same; exit 2)
`)
}

// buildF153V53UsedTwice: a single-use grant g1 is cited by r3 (first use,
// accepted). A later acceptance r5 of a second offer r4 carries r3 in its
// declared history: r3 stands, r5 is Rejected (M-2 and M-5 fail).
func buildF153V53UsedTwice(b *Builder) {
	const item = "task-153-used-twice"
	c := newV53Core(b, item, nil)
	g1 := c.singleGrant(b)
	offer1, ot1 := c.offer(b, "r1", [][32]byte{c.originDig}, [][32]byte{g1.Digest()})
	acc1 := c.accept(b, "r3", offer1, ot1, [][32]byte{offer1.Digest()}, [][32]byte{g1.Digest()})
	offer2, ot2 := c.offer(b, "r4", [][32]byte{c.originDig}, [][32]byte{g1.Digest()})
	acc2 := c.accept(b, "r5", offer2, ot2, [][32]byte{offer2.Digest(), acc1.Digest()}, [][32]byte{g1.Digest()})
	recs := []*record.Record{c.bH, c.bA, g1, c.origin, offer1, acc1, offer2, acc2}
	c.putExit(b, "H", "5", recs, 2)
	c.putExit(b, "A", "5", recs, 2)
	b.setReadme(`f153-v053-single-use-used-twice

Blueprint: V53 (bp26 5.4; bp26 3.3.1): a single-use authorisation used
twice, the second signer's chain holding the first use: the first stands,
the second is rejected. This fixture carries the whole tc1 history (no
roster, G1).

History (one item "task-153-used-twice", G1 no-roster, stage 0 "analyst",
exposed data L1, bindings bH and bA):
  g1 H's single allow to A (count 1) targeting stage 0, act 1, key A;
     scope accept analyst + read level 1 over data; source zero; no lifetime.
  r0 origin by H (terms with envelope).
  r1 offer H->A citing r0 and g1.
  r3 A accepts r1 citing g1: Accepted; assignee A; g1 used (first use stands).
  r4 a second offer H->A citing r0 and g1, its declared history omitting r3.
  r5 A accepts r4 citing g1, its previous set holding r3: r5's declared
     history contains the first use, so M-2 fails (offer r4's basis is not
     the assignee) and M-5 fails (single use consumed); r5 Rejected;
     assignee A remains.

Record labels and salts (8.1):
  bH body; bA body; g1 body; r0 body, terms; r1 body, offer-terms; r3 body;
  r4 body, offer-terms; r5 body; r1 material:disc; r1 material:data.

Readers/steps:
  H/5  check readers/H/5/bundle -t readers/H/5/trust  (r3 Accepted; r5
       Rejected on M-2 and M-5; assignee A, owner H; exit 2)
  A/5  check readers/A/5/bundle -t readers/A/5/trust  (same; exit 2)
`)
}

// buildF153V53MutuallyUnseen: two acceptances of two offers cite the same
// single-use grant g1 with neither use in the other's history; class 3,
// both Mismatch (M-5 single-use-unordered).
func buildF153V53MutuallyUnseen(b *Builder) {
	const item = "task-153-mutually-unseen"
	c := newV53Core(b, item, nil)
	g1 := c.singleGrant(b)
	offer1, ot1 := c.offer(b, "r1", [][32]byte{c.originDig}, [][32]byte{g1.Digest()})
	acc1 := c.accept(b, "r3", offer1, ot1, [][32]byte{offer1.Digest()}, [][32]byte{g1.Digest()})
	offer2, ot2 := c.offer(b, "r4", [][32]byte{c.originDig}, [][32]byte{g1.Digest()})
	acc2 := c.accept(b, "r5", offer2, ot2, [][32]byte{offer2.Digest()}, [][32]byte{g1.Digest()})
	recs := []*record.Record{c.bH, c.bA, g1, c.origin, offer1, acc1, offer2, acc2}
	c.putExit(b, "H", "5", recs, 3)
	c.putExit(b, "A", "5", recs, 3)
	b.setReadme(`f153-v053-single-use-mutually-unseen

Blueprint: V53 (bp26 5.4; bp26 3.3.1): two mutually unseen uses on separate
branches are class 3. This fixture carries the whole tc1 history (no
roster, G1).

History (one item "task-153-mutually-unseen", G1 no-roster, stage 0
"analyst", exposed data L1, bindings bH and bA):
  g1 H's single allow to A (count 1) targeting stage 0, act 1, key A.
  r0 origin by H.
  r1 offer H->A citing r0 and g1; r3 A accepts r1 citing g1.
  r4 offer H->A citing r0 and g1, its declared history omitting r3;
     r5 A accepts r4 citing g1 with prev only [r4], holding no use of g1.
  r3 and r5 are independently valid on their signers' chains and neither
     chain holds the other: two mutually unseen single uses, class 3; both
     M-5 fail single-use-unordered and both verdicts are Mismatch; the
     position is uncertain/class 3.

Record labels and salts (8.1):
  bH body; bA body; g1 body; r0 body, terms; r1 body, offer-terms; r3 body;
  r4 body, offer-terms; r5 body; r1 material:disc; r1 material:data.

Readers/steps:
  H/5  check readers/H/5/bundle -t readers/H/5/trust  (r3 and r5 Mismatch,
       class 3; exit 3)
  A/5  check readers/A/5/bundle -t readers/A/5/trust  (same; exit 3)
`)
}

// buildF153V53NoReportPoints: terms state an explicit empty report-point
// list; the assignee signs completion and then closes on it.
func buildF153V53NoReportPoints(b *Builder) {
	const item = "task-153-no-report-points"
	c := newV53Core(b, item, []record.Point{})
	g1 := standingGrant(b, "g1", c.h, c.bH.Digest(), c.a.Public(), item, c.termsDig, "analyst", 1, [][32]byte{c.dataDig})
	offer, otDig := c.offer(b, "r1", [][32]byte{c.originDig}, [][32]byte{g1.Digest()})
	acc := c.accept(b, "r3", offer, otDig, [][32]byte{offer.Digest()}, [][32]byte{g1.Digest()})
	result := b.Material("r4", "result", []byte("result"))
	completion := sign(c.a, record.Header{
		V: 1, Type: record.TypeCompletion, Item: item, Terms: c.termsDig,
		Signer: c.a.Public(), Binding: c.bA.Digest(), Prev: [][32]byte{acc.Digest()},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, Basis: acc.Digest(),
	}, &record.CompletionBody{Salt: b.Salt("r4", "body"), Result: result, Criteria: []string{"c1"}})
	closure := sign(c.a, record.Header{
		V: 1, Type: record.TypeClosure, Item: item, Terms: c.termsDig,
		Signer: c.a.Public(), Binding: c.bA.Digest(), Prev: [][32]byte{completion.Digest()},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, Outcome: 1, Basis: completion.Digest(),
	}, &record.ClosureBody{Salt: b.Salt("r5", "body"), Note: []byte("satisfied")})
	recs := []*record.Record{c.bH, c.bA, g1, c.origin, offer, acc, completion, closure}
	c.putExit(b, "H", "5", recs, 0)
	c.putExit(b, "A", "5", recs, 0)
	b.setReadme(`f153-v053-single-use-no-report-points

Blueprint: V53 (bp26 5.4; bp26 3.2.3 and 3.3 close report-free): terms
stating "no report points": the assignee finishes and closes. This fixture
carries the whole tc1 history (no roster, G1).

History (one item "task-153-no-report-points", G1 no-roster, stage 0
"analyst", exposed data L1, bindings bH and bA, terms report points an
explicit empty list):
  g1 H's standing grant to A (analyst, L1).
  r0 origin by H (terms with the empty report-point list).
  r1 offer H->A citing r0 and g1; r3 A accepts r1 citing g1: Accepted;
     assignee A, owner H.
  r4 A's completion (basis r3), result material "result" of label r4,
     criteria c1.
  r5 A's closure report-free (basis r4, outcome satisfied): valid because
     the terms state an explicit empty report-point list and A is the
     settled assignee; state closed-satisfied; after closure no act counts.

Record labels and salts (8.1):
  bH body; bA body; g1 body; r0 body, terms; r1 body, offer-terms; r3 body;
  r4 body, material:result; r5 body; r1 material:disc; r1 material:data.

Readers/steps:
  H/5  check readers/H/5/bundle -t readers/H/5/trust  (r3 Accepted, r5
       closure valid; state closed-satisfied, assignee A, owner H; exit 0)
  A/5  check readers/A/5/bundle -t readers/A/5/trust  (same; exit 0)
`)
}

// buildF153V53CompletionReported: silent terms default to a report to the
// owner at completion; the completion and report move nothing.
func buildF153V53CompletionReported(b *Builder) {
	const item = "task-153-completion-reported"
	c := newV53Core(b, item, nil)
	g1 := standingGrant(b, "g1", c.h, c.bH.Digest(), c.a.Public(), item, c.termsDig, "analyst", 1, [][32]byte{c.dataDig})
	offer, otDig := c.offer(b, "r1", [][32]byte{c.originDig}, [][32]byte{g1.Digest()})
	acc := c.accept(b, "r3", offer, otDig, [][32]byte{offer.Digest()}, [][32]byte{g1.Digest()})
	result := b.Material("r4", "result", []byte("result"))
	completion := sign(c.a, record.Header{
		V: 1, Type: record.TypeCompletion, Item: item, Terms: c.termsDig,
		Signer: c.a.Public(), Binding: c.bA.Digest(), Prev: [][32]byte{acc.Digest()},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, Basis: acc.Digest(),
	}, &record.CompletionBody{Salt: b.Salt("r4", "body"), Result: result, Criteria: []string{"c1"}})
	report := sign(c.a, record.Header{
		V: 1, Type: record.TypeReport, Item: item, Terms: c.termsDig,
		Signer: c.a.Public(), Binding: c.bA.Digest(), Prev: [][32]byte{completion.Digest()},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		ReportPoint: "completion", Basis: acc.Digest(),
	}, &record.ReportBody{Salt: b.Salt("r5", "body"), Text: []byte("result ready")})
	recs := []*record.Record{c.bH, c.bA, g1, c.origin, offer, acc, completion, report}
	c.putExit(b, "H", "5", recs, 0)
	c.putExit(b, "A", "5", recs, 0)
	b.setReadme(`f153-v053-single-use-completion-reported

Blueprint: V53 (bp26 5.4; bp26 3.2.3): silent terms default to a report to
the owner at completion. This fixture carries the whole tc1 history (no
roster, G1).

History (one item "task-153-completion-reported", G1 no-roster, stage 0
"analyst", exposed data L1, bindings bH and bA, terms silent on report
points):
  g1 H's standing grant to A (analyst, L1).
  r0 origin by H (no report-point field, the silent default).
  r1 offer H->A citing r0 and g1; r3 A accepts r1 citing g1: Accepted;
     assignee A, owner H.
  r4 A's completion (basis r3), result material "result" of label r4.
  r5 A's report to the owner H at point "completion" (basis r3, prev r4):
     valid under the silent default; moves nothing; state completed;
     assignee A, owner H.

Record labels and salts (8.1):
  bH body; bA body; g1 body; r0 body, terms; r1 body, offer-terms; r3 body;
  r4 body, material:result; r5 body; r1 material:disc; r1 material:data.

Readers/steps:
  H/5  check readers/H/5/bundle -t readers/H/5/trust  (r3 Accepted, r4 and
       r5 counts; state completed, assignee A, owner H; exit 0)
  A/5  check readers/A/5/bundle -t readers/A/5/trust  (same; exit 0)
`)
}
