package fixture

import (
	"fmt"
	"strings"

	"github.com/mmini-bot/taskchain/internal/record"
)

// v156Base holds the V63 no-roster history: r0 origin, r1 offer H->A with G1,
// r3 A's acceptance, r4 offer A->B with derived G2, r6 B's acceptance, r7
// offer B->C citing the inherited G2, r9 C's rejected acceptance, r10 offer
// B->C citing the expired G2, r11 C's rejected acceptance.
type v156Base struct {
	item string
	bH   *record.Record
	bA   *record.Record
	bB   *record.Record
	bC   *record.Record
	g1   *record.Record
	g2   *record.Record

	origin  *record.Record
	offer1  *record.Record
	acc3    *record.Record
	offer4  *record.Record
	acc6    *record.Record
	offer7  *record.Record
	acc9    *record.Record
	offer10 *record.Record
	acc11   *record.Record

	tcfg  trustConfig
	place []trustPlacement
}

func buildV156Base(b *Builder, item string) *v156Base {
	f := &v156Base{item: item}
	h := b.Key("H")
	a := b.Key("A")
	bb := b.Key("B")
	c := b.Key("C")
	coord := b.Key("coordinator")

	f.bH = b.binding(h, "bH", "H")
	f.bA = b.binding(a, "bA", "A")
	f.bB = b.binding(bb, "bB", "B")
	f.bC = b.binding(c, "bC", "C")

	discMat := b.Material("r0", "disc", []byte("disclosure material"))
	dataDig := b.Material("r1", "data", []byte("exposed data"))
	stages := []record.Stage{
		{Role: "analyst", Conditions: condV1(), Floor: 3},
		{Role: "reviewer", Conditions: condV1(), Floor: 3},
	}
	points := []record.Point{{Name: "return", Return: 1}}
	terms := record.Terms{
		Identifier:       item,
		Salt:             b.Salt("r0", "terms"),
		Outcome:          []byte("outcome"),
		Stages:           stages,
		Owner:            record.Owner{Kind: 1},
		ChangePermission: 0,
		Grade:            "G3",
		Points:           points,
		Reassignment:     0,
		Dangerous:        record.Dangerous{Categories: []string{"none"}},
		Envelope: &record.Envelope{
			Declarations: declarations(),
			Limits:       termsLimits(discMat),
		},
		RefusalAllowance: 0,
		Dispute:          "none",
	}
	termsBytes, err := record.EncodeTerms(terms)
	if err != nil {
		panic(err)
	}
	termsDig := record.TermsDigest(termsBytes)

	clock := "day"
	pointT1 := "T1"
	roleAnalyst := "analyst"
	roleReviewer := "reviewer"
	lvl := byte(1)
	scopeActs := []record.GrantAct{
		{Act: 1, Role: &roleAnalyst},
		{Act: 1, Role: &roleReviewer},
		{Act: 2, Level: &lvl},
	}
	scopeData := [][32]byte{dataDig}

	// G1: H's own standing grant to A, analyst and reviewer accept roles and
	// read L1 over the exposed data, until day@T1.
	f.g1 = sign(h, record.Header{
		V: 1, Type: record.TypeGrant, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: f.bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
		Grantee: a.Public(), GrantCount: 3, Revocation: 1,
		Lifetime: record.Lifetime{Kind: 1, Clock: &clock, Point: &pointT1},
	}, &record.GrantBody{
		Salt: b.Salt("g1", "body"),
		Scope: record.Scope{
			Item: item, Terms: termsDig, Acts: scopeActs, Data: scopeData,
		},
	})
	g1Dig := f.g1.Digest()

	// G2: A's derived standing grant to B citing G1, same scope, same lifetime.
	f.g2 = sign(a, record.Header{
		V: 1, Type: record.TypeGrant, Item: item, Terms: termsDig,
		Signer: a.Public(), Binding: f.bA.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
		Grantee: bb.Public(), GrantCount: 3, Revocation: 1,
		GrantSource: g1Dig,
		Lifetime:    record.Lifetime{Kind: 1, Clock: &clock, Point: &pointT1},
	}, &record.GrantBody{
		Salt: b.Salt("g2", "body"),
		Scope: record.Scope{
			Item: item, Terms: termsDig, Acts: scopeActs, Data: scopeData,
		},
	})
	g2Dig := f.g2.Digest()

	origin := sign(h, record.Header{
		V: 1, Type: record.TypeOrigin, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: f.bH.Digest(), Roster: record.Roster{Kind: 0},
		HLevel: 1, BLevel: 1,
	}, &record.OriginBody{Salt: b.Salt("r0", "body"), Terms: terms})
	originDig := origin.Digest()

	window := &record.Window{Clock: "day", Point: "one"}
	mkOfferTerms := func(label, role string, issuer, receiver [32]byte) (*record.OfferTerms, [32]byte) {
		ot := offerTerms(b, label, role, points, discMat, issuer, receiver, 1, dataDig)
		otBytes, err := record.EncodeOfferTerms(ot)
		if err != nil {
			panic(err)
		}
		return &ot, record.OfferTermsDigest(otBytes)
	}

	ot1, ot1Dig := mkOfferTerms("r1", "analyst", h.Public(), a.Public())
	offer1 := sign(h, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: h.Public(), Binding: f.bH.Digest(), Prev: [][32]byte{originDig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: originDig, OfferPrior: h.Public(), OfferReceiver: a.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r1", "body"), Stage: 0, Role: "analyst",
		OfferTerms: ot1, Grants: [][32]byte{g1Dig}, Window: window,
	})
	offer1Dig := offer1.Digest()

	checking := byte(1)
	acc3 := sign(a, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: a.Public(), Binding: f.bA.Digest(), Prev: [][32]byte{offer1Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offer1Dig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r3", "body"), Role: "analyst",
		Conditions: acceptCondV1(),
		Permission: record.Permission{Source: 1, Grants: [][32]byte{g1Dig}},
		OfferTerms: &ot1Dig, Checking: &checking,
	})
	acc3Dig := acc3.Digest()

	ot4, ot4Dig := mkOfferTerms("r4", "reviewer", a.Public(), bb.Public())
	offer4 := sign(a, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: a.Public(), Binding: f.bA.Digest(), Prev: [][32]byte{acc3Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: acc3Dig, OfferPrior: a.Public(), OfferReceiver: bb.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r4", "body"), Stage: 1, Role: "reviewer",
		OfferTerms: ot4, Grants: [][32]byte{g2Dig}, Window: window,
	})
	offer4Dig := offer4.Digest()

	acc6 := sign(bb, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: bb.Public(), Binding: f.bB.Digest(), Prev: [][32]byte{offer4Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offer4Dig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r6", "body"), Role: "reviewer",
		Conditions: acceptCondV1(),
		Permission: record.Permission{Source: 1, Grants: [][32]byte{g2Dig}},
		OfferTerms: &ot4Dig, Checking: &checking,
	})
	acc6Dig := acc6.Digest()

	ot7, ot7Dig := mkOfferTerms("r7", "reviewer", bb.Public(), c.Public())
	offer7 := sign(bb, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: bb.Public(), Binding: f.bB.Digest(), Prev: [][32]byte{acc6Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: acc6Dig, OfferPrior: bb.Public(), OfferReceiver: c.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r7", "body"), Stage: 1, Role: "reviewer",
		OfferTerms: ot7, Grants: [][32]byte{g2Dig}, Window: window,
	})
	offer7Dig := offer7.Digest()

	acc9 := sign(c, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: c.Public(), Binding: f.bC.Digest(), Prev: [][32]byte{offer7Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offer7Dig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r9", "body"), Role: "reviewer",
		Conditions: acceptCondV1(),
		Permission: record.Permission{Source: 1, Grants: [][32]byte{g2Dig}},
		OfferTerms: &ot7Dig, Checking: &checking,
	})
	acc9Dig := acc9.Digest()

	ot10, ot10Dig := mkOfferTerms("r10", "reviewer", bb.Public(), c.Public())
	offer10 := sign(bb, record.Header{
		V: 1, Type: record.TypeOffer, Item: item, Terms: termsDig,
		Signer: bb.Public(), Binding: f.bB.Digest(), Prev: [][32]byte{acc6Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1,
		OfferKind: 1, OfferBasis: acc6Dig, OfferPrior: bb.Public(), OfferReceiver: c.Public(),
	}, &record.OfferBody{
		Salt: b.Salt("r10", "body"), Stage: 1, Role: "reviewer",
		OfferTerms: ot10, Grants: [][32]byte{g2Dig}, Window: window,
	})
	offer10Dig := offer10.Digest()

	acc11 := sign(c, record.Header{
		V: 1, Type: record.TypeAcceptance, Item: item, Terms: termsDig,
		Signer: c.Public(), Binding: f.bC.Digest(), Prev: [][32]byte{offer10Dig},
		Roster: record.Roster{Kind: 0}, HLevel: 1, BLevel: 1, OfferDigest: offer10Dig,
	}, &record.AcceptanceBody{
		Salt: b.Salt("r11", "body"), Role: "reviewer",
		Conditions: acceptCondV1(),
		Permission: record.Permission{Source: 1, Grants: [][32]byte{g2Dig}},
		OfferTerms: &ot10Dig, Checking: &checking,
	})
	_ = acc9Dig
	_ = acc11

	aH := b.assertionFull(coord, "aH", h.Public(), "H", 1, "", false)
	aA := b.assertionFull(coord, "aA", a.Public(), "node1/A", 2, "node1", true)
	aB := b.assertionFull(coord, "aB", bb.Public(), "node1/B", 2, "node1", true)
	aC := b.assertionFull(coord, "aC", c.Public(), "node1/C", 2, "node1", true)

	f.origin, f.offer1, f.acc3, f.offer4, f.acc6 = origin, offer1, acc3, offer4, acc6
	f.offer7, f.acc9, f.offer10, f.acc11 = offer7, acc9, offer10, acc11
	f.tcfg = trustConfig{
		Issuers:         []trustIssuer{{Key: coord.Public(), Name: "coordinator"}},
		Assertions:      []*record.Record{aH, aA, aB, aC},
		EmptyPolicies:   true,
		EmptyPlacements: true,
	}
	f.place = []trustPlacement{
		{Clock: "day", Point: "T1", Record: acc3.Digest(), Side: "before"},
		{Clock: "day", Point: "T1", Record: acc6.Digest(), Side: "before"},
		{Clock: "day", Point: "T1", Record: acc9.Digest(), Side: "before"},
		{Clock: "day", Point: "T1", Record: offer10.Digest(), Side: "after"},
		{Clock: "day", Point: "T1", Record: acc11.Digest(), Side: "after"},
	}
	return f
}

// buildF156 builds f156-v063-grant-cascade-expiry: V63 at tc1 1.0.0, readers
// H, A, B, C at steps 00 to 08 and the same steps with x after exchange.
func buildF156(b *Builder) {
	const item = "task-156"
	f := buildV156Base(b, item)

	standing := []*record.Record{f.bH, f.bA, f.bB, f.bC, f.g1, f.g2}
	byLabel := map[string]*record.Record{
		"r0": f.origin, "r1": f.offer1, "r3": f.acc3, "r4": f.offer4,
		"r6": f.acc6, "r7": f.offer7, "r9": f.acc9, "r10": f.offer10, "r11": f.acc11,
	}
	recs := func(labels []string) []*record.Record {
		if len(labels) == 0 {
			return nil
		}
		out := append([]*record.Record{}, standing...)
		for _, l := range labels {
			out = append(out, byLabel[l])
		}
		return out
	}

	// Before-exchange delivery sets. Where a held acceptance cites an offer
	// or basis the reader did not receive directly, the cited record is
	// carried too so the checker can evaluate the row the sheet states.
	before := map[string]map[string][]string{
		"H": {
			"00": {"r0"},
			"01": {"r0", "r1"},
			"02": {"r0", "r1", "r3"},
			"03": {"r0", "r1", "r3"},
			"04": {"r0", "r1", "r3", "r4", "r6"},
			"05": {"r0", "r1", "r3", "r4", "r6"},
			"06": {"r0", "r1", "r3", "r4", "r6", "r7", "r9"},
			"07": {"r0", "r1", "r3", "r4", "r6", "r7", "r9"},
			"08": {"r0", "r1", "r3", "r4", "r6", "r7", "r9", "r10", "r11"},
		},
		"A": {
			"00": nil,
			"01": {"r0", "r1"},
			"02": {"r0", "r1", "r3"},
			"03": {"r0", "r1", "r3", "r4"},
			"04": {"r0", "r1", "r3", "r4", "r6"},
			"05": {"r0", "r1", "r3", "r4", "r6"},
			"06": {"r0", "r1", "r3", "r4", "r6", "r7", "r9"},
			"07": {"r0", "r1", "r3", "r4", "r6", "r7", "r9", "r10"},
			"08": {"r0", "r1", "r3", "r4", "r6", "r7", "r9", "r10", "r11"},
		},
		"B": {
			"00": nil,
			"01": {"r0"},
			"02": {"r0", "r1", "r3"},
			"03": {"r0", "r1", "r3", "r4"},
			"04": {"r0", "r1", "r3", "r4", "r6"},
			"05": {"r0", "r1", "r3", "r4", "r6", "r7"},
			"06": {"r0", "r1", "r3", "r4", "r6", "r7", "r9"},
			"07": {"r0", "r1", "r3", "r4", "r6", "r7", "r9", "r10"},
			"08": {"r0", "r1", "r3", "r4", "r6", "r7", "r9", "r10", "r11"},
		},
		"C": {
			"00": nil,
			"01": nil,
			"02": nil,
			"03": nil,
			"04": nil,
			"05": {"r0", "r1", "r3", "r4", "r6", "r7"},
			"06": {"r0", "r1", "r3", "r4", "r6", "r7", "r9"},
			"07": {"r0", "r1", "r3", "r4", "r6", "r7", "r9", "r10"},
			"08": {"r0", "r1", "r3", "r4", "r6", "r7", "r9", "r10", "r11"},
		},
	}
	// After-exchange records issued up to each step.
	issued := map[string][]string{
		"00": {"r0"},
		"01": {"r0", "r1"},
		"02": {"r0", "r1", "r3"},
		"03": {"r0", "r1", "r3", "r4"},
		"04": {"r0", "r1", "r3", "r4", "r6"},
		"05": {"r0", "r1", "r3", "r4", "r6", "r7"},
		"06": {"r0", "r1", "r3", "r4", "r6", "r7", "r9"},
		"07": {"r0", "r1", "r3", "r4", "r6", "r7", "r9", "r10"},
		"08": {"r0", "r1", "r3", "r4", "r6", "r7", "r9", "r10", "r11"},
	}
	steps := []string{"00", "01", "02", "03", "04", "05", "06", "07", "08"}
	readers := []string{"H", "A", "B", "C"}

	trustFor := func(reader string, exchanged bool) trustConfig {
		cfg := f.tcfg
		cfg.Placements = nil
		cfg.EmptyPlacements = false
		for _, p := range f.place {
			// C's before-exchange trust has no placement for r11: it holds
			// the record but cannot place it relative to T1.
			if !exchanged && reader == "C" && p.Record == f.acc11.Digest() {
				continue
			}
			cfg.Placements = append(cfg.Placements, p)
		}
		return cfg
	}

	for _, step := range steps {
		for _, reader := range readers {
			rel := "readers/" + reader + "/" + step
			b.putBundle(rel+"/bundle", recs(before[reader][step]), nil)
			b.putTrust(rel+"/trust", trustFor(reader, false))
			b.addCase(expectedSpec{
				reader: reader, step: step,
				report: reader + "-" + step + ".json", exit: exitFor156(step),
			})
		}
		for _, reader := range readers {
			xstep := step + "x"
			rel := "readers/" + reader + "/" + xstep
			b.putBundle(rel+"/bundle", recs(issued[step]), nil)
			b.putTrust(rel+"/trust", trustFor(reader, true))
			b.addCase(expectedSpec{
				reader: reader, step: xstep,
				report:     reader + "-" + xstep + ".json",
				peerReport: "@self:peer-" + xstep + ".json",
				exchanged:  true, exit: exitFor156(step),
			})
		}
	}

	b.setReadme(`f156-v063-grant-cascade-expiry

case: V63
sheet: corpus/v063-grant-cascade-expiry/CASE.md
source: bp212 5.4 V63; bp212 3.3.1; 3.5; 2.5.5
tc1: 1.0.0
readiness: full (differences from the sheet are recorded in QUESTIONS.md Q-48)
stop: none
roster: no roster in the records; party kind verified at G3 by the fleet
  coordinator's assertions aH, aA, aB, aC in every reader's trust

History (one item "task-156", no-roster records, terms grade G3, stages 0
analyst and 1 reviewer with floor G3 and condition c1, one report point
"return", terms with envelope, exposed data L1, advisory window on clock
"day" point "one"):
  r0   origin by H (reporter, default owner, first assignee), terms with
       envelope.
  g1   H's own standing grant to A key (scope: accept roles analyst and
       reviewer, read level 1 over the exposed data; lifetime until T1 on
       the named clock "day"), cited by r1 and r3.
  r1   offer H->A stage 0 analyst, basis r0, citing g1.
  r3   A accepts r1, stage 0 analyst, citing g1; signed before T1
       (placement day@T1 before).
  g2   A's derived standing grant to B key citing g1 (same scope, same
       lifetime day@T1; within g1's scope; cascade applies), cited by r4,
       r6, r7, r9, r10 and r11.
  r4   offer A->B stage 1 reviewer, basis r3, citing g2.
  r6   B accepts r4, stage 1 reviewer, citing g2; signed before T1
       (placement day@T1 before); g1 and g2 stand on B's chain.
  r7   offer B->C stage 1 reviewer, basis r6, citing g2 (the grant
       inherited through B; nothing of B's own to C key).
  r9   C accepts r7, stage 1 reviewer, citing g2 and nothing of its own;
       signed before T1; Rejected (M-5 no positive grant: g2 is A's grant
       to B, not a grant to C).
  r10  offer B->C stage 1 reviewer, basis r6, citing the expired g2;
       made after T1 (placement day@T1 after).
  r11  C accepts r10, stage 1 reviewer, citing g2 (whose source g1 is
       carried by g2's header); signed after T1 (placement day@T1 after).
Non-record event at step 07: the clock reaches T1; g1 expires and g2 falls
with its source by cascade; expiry moves nothing, so assignee B and owner H
are unchanged. The expiry is carried by the reader placement statements in
trust/placements.json, not by a record.

Holdings before exchange (actual delivery; the cited offer or basis of a
delivered acceptance is carried so the checker can evaluate it):
  H: 00 r0; 01 r0,r1; 02-03 r0,r1,r3; 04-05 +r4,r6; 06-07 +r7,r9; 08 +r10,r11.
  A: 00 none; 01 r0,r1; 02 +r3; 03 +r4; 04-05 +r6; 06 +r7,r9; 07 +r10; 08 +r11.
  B: 00 none; 01 r0; 02 +r1,r3; 03 +r4; 04 +r6; 05 +r7; 06 +r9; 07 +r10; 08 +r11.
  C: 00-04 none; 05 r0,r1,r3,r4,r6,r7; 06 +r9; 07 +r10; 08 +r11.
After exchange every reader holds every issued item record with the same
trust placements. C's before-exchange trust omits any placement for r11 (the
sheet's unavailable-standing case); the checker reports r11 as part of the
step-08 fork instead (see QUESTIONS.md Q-48 for the differences from the
sheet).

Trust held by every reader: issuers.json pins coordinator K_C; assertions/
holds aH (H, human), aA ("node1/A", agent), aB ("node1/B", agent), aC
("node1/C", agent) signed by K_C; policies.json empty; placements.json holds
day@T1 before for r3, r6, r9 and after for r10 and r11 (C before exchange
holds no r11 placement). Bindings bH, bA, bB, bC and grants g1, g2 are held
with the records in every bundle.

Record labels and salts (8.1):
  bH body; bA body; bB body; bC body; g1 body; g2 body;
  r0 body, terms; r0 material:disc; r1 body, offer-terms; r3 body;
  r4 body, offer-terms; r6 body; r7 body, offer-terms; r9 body;
  r10 body, offer-terms; r11 body; r1 material:data.
  aH body; aA body; aB body; aC body.

Readers/steps and exits (exit 0 for steps 00 to 05; exit 2 for 06 to 07
because C's acceptance r9 is Rejected; exit 3 for 08 because r9 and r11 are
both valid records on branches neither history orders, class 3 Mismatch:
Q-48):
  before exchange: readers/<R>/<SS> for R in H, A, B, C and SS in 00..08:
    taskchain check readers/<R>/<SS>/bundle -t readers/<R>/<SS>/trust
  after exchange: readers/<R>/<SS>x with the peer report expected/peer-<SS>x.json:
    taskchain check readers/<R>/<SS>x/bundle -t readers/<R>/<SS>x/trust \
      -c expected/peer-<SS>x.json --exchanged
  Exits: SS 00 to 05 -> 0; SS 06 to 07 -> 2; SS 08 -> 3. r3 Accepted from
  step 02; r6 Accepted from step 04; assignee A after r3 and assignee B
  after r6, owner H throughout; at step 07 expiry (placements day@T1 after
  for r10, r11) moves nothing. r9 and r11 both fail M-5 no positive grant
  (g2 is A's grant to B, not a grant to C); M-8 passes. At step 08 the
  checker marks r9 and r11 Mismatch (class 3) with position candidates C
  and last common r6, where the sheet expects both Rejected (and C before
  exchange r11 Pending), position assignee B (Q-48).

Per-reader/step commands and exit codes:
` + v156Commands(readers, steps))
}

func v156Commands(readers, steps []string) string {
	var sb strings.Builder
	for _, reader := range readers {
		for _, step := range steps {
			fmt.Fprintf(&sb, "  %s/%s  (exit %d)\n    taskchain check readers/%s/%s/bundle -t readers/%s/%s/trust\n",
				reader, step, exitFor156(step), reader, step, reader, step)
			x := step + "x"
			fmt.Fprintf(&sb, "  %s/%s  (exit %d)\n    taskchain check readers/%s/%s/bundle -t readers/%s/%s/trust -c expected/peer-%s.json --exchanged\n",
				reader, x, exitFor156(step), reader, x, reader, x, x)
		}
	}
	return sb.String()
}

func exitFor156(step string) int {
	switch step {
	case "08":
		return 3
	case "06", "07":
		return 2
	}
	return 0
}
