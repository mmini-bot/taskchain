package fixture

import "github.com/mmini-bot/taskchain/internal/record"

// buildF149 builds f149-v049-unreachable-owner: the tc1 G3 prefix of V49
// (origin H, offer H->A, acceptance r3, offer r6 A->B, acceptance r8), read
// by H, A and B at steps 4 and 9. The owner records ab (absence), xb (owner
// claim), x2 (change request), x3 (owner claim) and xh (former owner
// decision) are beyond tc1 v1 and remain paper; both variants share this
// tc1 prefix.
func buildF149(b *Builder) {
	const item = "task-149"
	f := buildG3Base(b, item, true, true, true)

	step4 := []*record.Record{f.bH, f.bA, f.bB, f.origin, f.offer1, f.acc3}
	step9 := []*record.Record{f.bH, f.bA, f.bB, f.origin, f.offer1, f.acc3, f.offer6, f.acc8}
	for _, reader := range []string{"H", "A", "B"} {
		rel4 := "readers/" + reader + "/4"
		b.putBundle(rel4+"/bundle", step4, nil)
		b.putTrust(rel4+"/trust", f.tcfg)
		b.addCase(expectedSpec{reader: reader, step: "4", report: reader + "-4.json", exit: 0})

		rel9 := "readers/" + reader + "/9"
		b.putBundle(rel9+"/bundle", step9, nil)
		b.putTrust(rel9+"/trust", f.tcfg)
		b.addCase(expectedSpec{reader: reader, step: "9", report: reader + "-9.json", exit: 0})
	}

	b.setReadme(`f149-v049-unreachable-owner

Blueprint: V49 (bp26 5.4; bp212 3.2.2, 4.4 class 2): an unreachable owner and
a roster-shown successor. This fixture carries the tc1 prefix to B's
acceptance r8 and readers H, A, B at steps 4 and 9; the owner records ab
(absence), xb (B's owner claim), x2 (change request), x3 (C's owner claim)
and xh (H's later owner signature) are beyond tc1 v1 and remain paper (Q-4,
Q-11). The permission and suspended variants share this tc1 prefix.

History (one item "task-149", G3 org roster fleet version 1, entries H, A,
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
  H/4, A/4, B/4  check readers/<name>/4/bundle -t readers/<name>/4/trust
       (holds r0,r1,r3; r3 Accepted, assignee A, owner H; exit 0)
  H/9, A/9, B/9  check readers/<name>/9/bundle -t readers/<name>/9/trust
       (holds r0,r1,r3,r6,r8; r3 and r8 Accepted, assignee B, owner H; exit 0)
`)
}
