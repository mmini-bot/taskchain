package fixture

import "github.com/mmini-bot/taskchain/internal/record"

// buildF144 builds f144-v044-delayed-acceptance: the tc1 G3 prefix of V44
// (origin H, offer H->A, acceptance r3, offer r6 A->B, acceptance r8), with
// reader H at step 9 holding r0, r1, r3, r6 (offer r6 open, assignee A) and
// readers A and B at step 9 holding r8 too (assignee B). H's R-3 decision x1
// for C and C's acceptance r9 are beyond tc1 v1 and remain paper.
func buildF144(b *Builder) {
	const item = "task-144"
	f := buildG3Base(b, item, true, true, true)

	trustOnly := f.tcfg
	// H did not hold r8 at step 9; A and B hold it.
	hRecs := []*record.Record{f.bH, f.bA, f.bB, f.origin, f.offer1, f.acc3, f.offer6}
	allRecs := []*record.Record{f.bH, f.bA, f.bB, f.origin, f.offer1, f.acc3, f.offer6, f.acc8}

	b.putBundle("readers/H/9/bundle", hRecs, nil)
	b.putTrust("readers/H/9/trust", trustOnly)
	b.addCase(expectedSpec{reader: "H", step: "9", report: "H-9.json", exit: 0})

	for _, reader := range []string{"A", "B"} {
		rel := "readers/" + reader + "/9"
		b.putBundle(rel+"/bundle", allRecs, nil)
		b.putTrust(rel+"/trust", trustOnly)
		b.addCase(expectedSpec{reader: reader, step: "9", report: reader + "-9.json", exit: 0})
	}

	b.setReadme(`f144-v044-delayed-acceptance

Blueprint: V44 (bp26 5.4; bp212 3.5, 3.7 rule 5, 4.4 class 3): a delayed
acceptance and the R-3 reassignment decision for C. This fixture carries the
tc1 prefix to B's acceptance r8 (steps 00 to 09) and two reader views; H's
R-3 decision x1 for C (possible holders B and C, branch C) and C's acceptance
r9 are beyond tc1 v1 and remain paper (Q-4, Q-11).

History (one item "task-144", G3 org roster fleet version 1, entries H, A,
B, C; stages 0 analyst and 1 reviewer floor G3; one report point "return";
terms with envelope; advisory window on each offer):
  r0 origin by H (entry H); H reporter, default owner, first assignee.
  r1 offer H->A stage 0 analyst (basis r0), entry H.
  r3 A accepts r1 (stage 0 analyst), entry A, permission source organisation
     roster 2, condition c1 supported citing E_A.
  r6 offer A->B stage 1 reviewer (basis r3), entry A, advisory window on the
     named clock "day".
  r8 B accepts r6 (stage 1 reviewer), entry B, permission source 2,
     condition c1 supported citing E_B.
  Offers carry no offer-terms with a roster; acceptances carry no claim at
     G3 (the key binding stands in).

Trust held by every reader: issuers.json pins coordinator K_C; rosters/ holds
b_C (K_C's binding, facts unknown) and entries E_H (human, owner), E_A
("node1/A", agent, node "node1", analyst), E_B ("node1/B", agent, node
"node1", reviewer), E_C ("node1/C", agent, node "node1", reviewer);
assertions/ holds aH, aA, aB, aC; policies.json empty; placements.json
empty. Party bindings bH, bA, bB are held with the records. The roster digest
is the material digest (salt label "roster", field "material:roster") of
canonical JSON {"entries":[A,B,C,H],"id":"fleet","issuer":<K_C>,"version":1},
each body the entry's header 11 digest.

Record labels and salts (8.1):
  b_C body; E_H body; E_A body; E_B body; E_C body;
  bH body; bA body; bB body; aH body; aA body; aB body; aC body;
  r0 body, terms; r0 material:disc; r1 body; r3 body; r6 body; r8 body;
  roster material:roster.

Readers/steps:
  H/9  check readers/H/9/bundle -t readers/H/9/trust  (holds r0,r1,r3,r6;
       offer r6 open, assignee A, owner H, pending B; r3 Accepted; exit 0)
  A/9  check readers/A/9/bundle -t readers/A/9/trust  (holds r0,r1,r3,r6,r8;
       r3 and r8 Accepted, assignee B, owner H; exit 0)
  B/9  check readers/B/9/bundle -t readers/B/9/trust  (holds r0,r1,r3,r6,r8;
       r3 and r8 Accepted, assignee B, owner H; exit 0)
`)
}
