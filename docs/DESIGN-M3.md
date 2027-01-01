Historical document: the frozen normative specification is docs/SPEC-v1.md (version 1.0.0); this file is kept unchanged for reference.

taskchain - DESIGN ADDENDUM M3: ROSTER EVIDENCE

Change note. Addendum v2 = v1 plus the round-57 review fixes (five items). Touched: Status, A0 (new; amends v4 2.1, 3.3, 3.5, 6.2), A1, A3, A4, A5, A6, A7, A8; A2 lightly reworded, no rule change.

Status. DESIGN v4 addendum for M3. It replaces "unknown until M3" in 2.2 (origin floor), 6.5 (M-5, M-8) and 8.2 (f001), and adds type 20 read from rosters/ (7.2). Task rosters (kind 2) stay "unavailable: task roster evidence". No other rule changes except A0.

A0. AMENDMENTS TO v4
- 2.1 standing records: add "roster entry (type 20, trust evidence only)".
- 3.3 types: add "20 roster"; header 3 "-" and header 4 zero also for roster.
- 3.5: a declared history also holds the roster references (header 8 tuples) of its records (A3).
- 6.2 ignored reasons: add ignored/trust-only, for a type 20 record in a bundle.
- testdata/codes.txt gains every code named here.

A1. THE ROSTER EXTRACT RECORD (type 20, "roster")

One record is one entry; an extract is the entries a reader holds for one (issuer, id, version). taskchain never forms the roster.

Header: 1 v 1; 2 type 20; 3 item "-"; 4 terms zero; 5 signer: the issuer key; 6 binding: the issuer's binding statement; 7 prev empty; 8 roster: kind 1, fields 2 to 6 present, issuer = signer; 9 hlevel (1 to 3); 10 blevel; 11 body. H 16 subject k; 17 principal t (human: plain id; agent: node/name); 18 kind e (1 human, 2 agent); 19 node t O.

Body: 1 salt b; 2 grade e (0 to 4, for the subject's binding); 3 anchored e O (1: anchored G2 under bp 3.3; only with grade 2); 4 roles S s {1 role t; 2 level e (highest data level receivable in that role); 3 conditions S s {1 name t; 2 need e (1 declared, 2 verified); 3 value b}}; 5 source d (zero: the issuer's own org authority, the TR-10 source; else a grant (5.1), A4 step 4); 6 freshness s O {1 clock t; 2 until t} (absent: in force until superseded); 7 effective s O {1 clock t; 2 point t} (where this version takes effect).

Header 8.5 is the issuer's material digest (3.4) of the full version; readers cannot recompute it and rely on each entry's signature. 8.6 names the entry.

Uniqueness. Canonical sets may hold distinct elements sharing a name. An entry holds at most one role per role name, and each role at most one condition per condition name; otherwise the record fails authentication (roster/duplicate-name). A version holds at most one entry per entry name and per subject (A3 stage C).

In a bundle, type 20 is ignored and listed (ignored/trust-only).

A2. WHAT AN ENTRY STATES

"Key k is principal p of kind h (on node n), at grade g; it holds roles R, each up to data level l with conditions C, by authority s, fresh until u on clock c, as entry e of roster (i, id, v, d)." It states all an assertion (4.2) states. A condition's need is the highest need the entry meets for it: 2 is the issuer's attestation, 1 a declaration the issuer relays unchecked.

Item records and bindings name their signer's entry.

A3. VERIFYING AN ENTRY

A citer is a record whose header 8 names an entry. Stages run in order, each using only earlier results; fail beats unknown beats pass.

Stage A, authentication. A held type 20 record is authenticated when it decodes and verifies (else F18, 7.2), its signer is pinned in issuers.json, header 8.2 is the signer and names are unique (A1). Unpinned: unauthenticated; a citer of it is unknown (roster/issuer-unpinned). The pin authenticates; header 6's binding, if held, must be a valid binding by the same key (else fail, roster/issuer-binding). An authenticated record is the citer's entry when header 8.2 to 8.6 equal the citer's and its subject is the citer's signer (else fail, roster/subject-differs). Unauthenticated records count for nothing later.

History. An entry is in a citer's history when a roster reference there (A0) names it; other held entries are outside it.

Stage B, time.
1. In force: the version the citer names, at least every version of that (issuer, id) its history references, else the citer is invalid (<type>/roster-regressed); two digests for one version in its history: invalid (<type>/roster-digest-differs).
2. Freshness: no until passes. With until, a placement putting the citer after it fails (roster/stale; in history, so Rejected); before it passes; none: unknown (roster/freshness-unplaced).
3. Superseding: an authenticated later version the history never references matters only if its entry for the subject or name differs in a used field. Its effective point placed before the citer fails (roster/superseded); after, no effect; no effective point or no placement: unknown (roster/superseded-unordered). Outside the history: Pending, or Mismatch under reliance (6.4).

Placements order on their named clock only. The citer is after a point when it or any record in its history is placed after it; before only when the citer itself is placed before it. Both: unknown (roster/placement-conflict). No trusted clock: a pass never means current.

Stage C, contradiction. Two authenticated entries of one (issuer, id, version) sharing an entry name or subject with different record digests, or carrying different 8.5 digests, are issuer equivocation: that version fails for every citer (roster/contradicted, naming both); Rejected if both are in the citer's history, else Pending, or Mismatch under reliance. A digest named only in a party's record is its signer's claim, counted only against that signer (stage B step 1).

Issuer assertions verify by stage A (signature, pin, subject), stage B step 2, and stage C for differing assertions on one subject.

A4. M-5, ROSTER BRANCH

Applies when the acceptance's header 8 kind is 1 (0: no-roster branch; 2: unknown, M-5/task-roster-unavailable). Any fail fails M-5, else any unknown, else pass.
1. Same roster: acceptance, offer and origin name one issuer and id (else fail, M-5/roster-differs).
2. Source: body 4 source 2 (else fail, M-5/source-mismatch); the acceptance's grants equal the offer's; no single refusal of the act in its history.
3. Entry: the acceptor's entry at the version in force is held and passes stage A. Not held: unknown (M-5/roster-entry-missing, naming the roster digest and entry).
4. Authority. Source zero: the pinned issuer's org authority. Otherwise the entry records a delegation: the granter gave the subject the role; the issuer records it, adds no authority and only narrows the grant. The acceptance must cite the source grant in body 4 grants, putting it in its history (else fail, M-5/source-not-cited); not held: unknown (M-5/source-missing); granter's binding missing: unknown (M-5/source-binding-unresolved), failing: fail. The grant must be positive, with grantee the acceptor (the entry's subject), scope covering this item, terms digest, an accept-role act for the stage's role and a read act per exposed digest at its level, a single allow's target naming this item, terms, stage, act and key; and it must stand at the acceptance's position (5.2), own (granter = offer signer) or derived. Otherwise fail (M-5/no-positive-grant). A grant to another key, standing or not, never suffices.
5. Role: the stage's role is among the entry's roles (else fail, M-5/role-not-held).
6. Level: X (A5) is not above that role's level (else fail, M-5/level-above-role).
7. Conditions: each stage condition the entry lists for that role has the stage's value (else fail, M-5/condition-contradicted); unlisted ones are left to M-4.
8. Time and contradiction: A3 stages B and C for the entry.
9. Binding: the acceptor's binding is held (else unknown, M-5/binding-missing), verifies, names this roster and entry and gives the entry's principal (else fail, M-5/binding-differs).
10. Policies: cited policies match reader pins at the origin's version (unpinned: unknown).

An org extract plus a kind assertion is insufficient: the assertion gives holder and kind, not permission, and others' entries prove only membership of others.

A5. M-8, ROSTER BRANCH

Applies under header 8 kind 1.
1. Stage floor F: terms 4 floor of the offer's stage.
2. Offering floor: the offer signer's grade (for the offer) is at least F.
3. X: the highest of the offer's and the origin's hlevel and blevel, each terms 13 disclosure level, and each read-act level in grants the acceptance cites. D: L0, L1 need G1; L2 G3 or anchored G2; L3 G3 (bp 3.3, provisional).
4. Accepting floor: the acceptor's grade is at least max(F, D). An anchored G2 meets D at L2, never an F above G2.

Grade evidence for a key, for the record needing it: (a) the entry that record names, passing A3; (b) a verified issuer assertion, meeting G3 (section 10), never anchored; (c) the verified binding, G1, counted only where no entry or assertion is held. Entries and assertions combine to the lowest grade any verified one states. Fail (M-8/floor-not-met) if qualifying verified evidence states a grade below the need: an entry or assertion, or a binding where the need is G1; a binding alone above G1 is grade-evidence-missing, not a fail. Unknown (M-8/grade-evidence-missing) if no qualifying evidence is verified (none held, none for this key, or any held evidence is unknown or only a binding where more than G1 is needed). Pass needs verified evidence at or above the need: a verified binding suffices only where the need is G1 and no entry or assertion is held; for a need above G1 at least one verified entry or assertion is required. Grade evidence never passes on absence. The same rule decides the origin floor (2.2).

A6. SUPPORTED MARKS

4.1 stands. From M3 a mark's evidence digest may name an entry or assertion, supporting only what it states: principal and human kind (H 17, H 18), permission (a role in the entry), a stage condition (same name and value at need 2; need 1 meets only a declared need). Continuity, instance and origin (O-1, N-10): citing one fails. Other evidence stays unknown in v1.

Verified: held, passing A3 for the marker's key, same value. Failed, any need: held but failing stage A, a different value, placed stale, or contradicted within the marker's history. Supersession (A3 step 3) is outside the marker's history in every case, even when a placement establishes it: unknown when unordered, failed (Mismatch) under reliance, Pending otherwise; it never makes the mark Rejected. Unknown (not held, unpinned, unplaced, unordered, contradicted outside the history): it meets a declared need and leaves a verified need unknown, naming the digest.

Bytes compare exactly, unnormalised: principal fact = the ASCII bytes of H 17; human-kind fact = one byte, 0x01 human or 0x02 agent, equal to H 18; permission fact = the ASCII bytes of one entry role name; condition value = the entry condition's value.

A7. FIXTURE f001 FROM M3

Section 1 stands: each reader holds an issuer assertion per key. No record changes or is re-signed (D-13).

Roster: kind 1; issuer K_C, the fleet coordinator's key (party "coordinator", seed per 8.1); id "fleet"; version 1; digest the material digest, salt per 8.1 (label "roster", field "material:roster"), of the canonical JSON (3.8) {"entries":[{"body","entry"}],"id":"fleet","issuer","version":1}, entries A, B, H in order, "body" each entry's header 11 digest. Item records name version 1 and their signer's entry: r0, r1, r13, r15 "H"; r3, r6 "A"; r8, r11, r12 "B". Acceptances r3, r8, r13 have body 4 source 2 and no grants.

"build f001" writes each reader's trust (since M1; before M3 listed ignored/before-m3):
- rosters/: b_C, K_C's binding (party "coordinator", header 8 kind 0, facts unknown); E_H (H, human, role owner), E_A ("node1/A", agent, node "node1", analyst), E_B ("node1/B", agent, node "node1", reviewer). Each entry: header 6 b_C, hlevel 1, blevel 1; grade 3, not anchored; role level 1; source zero; no freshness or effective point; its role's stage conditions at need 2 with the terms' values; body salt labels E_H, E_A, E_B.
- assertions/: one per key by K_C, matching its entry, no freshness.
- issuers.json pins K_C ("coordinator"); policies.json pins exactly the origin's cited policies; placements.json empty.

All f001 records have hlevel 1 and blevel 1 and terms 13 is absent, so X = L1, D = G1; every stage floor is G3. Party bindings mark principal, human kind and permission supported, citing the party's entry, the rest unknown; acceptances mark each need-2 condition supported, citing the signer's entry. Seeds and salts derive from names, so M1 signed r3, r8 and r13 over these digests: the acceptances already carry them; M3 changes only the reader.

Minimum per check: origin E_H; r3 E_H, E_A; r8 E_A, E_B and r3's; r13 E_B, E_H, r3's and r8's; each with b_C, assertions and pins. Readers H, A, B hold it all at every step.

Expected, replacing "Before M3": r3, r8, r13 Accepted (M-5, M-8 pass; M-7 deferred); every other record valid; nothing undetermined, invalid or ignored. Assignee B after step 9; after step 15 (reader H; A and B after 16) "closed-satisfied", owner H, no pending parties; exit 0. Without rosters/ acceptances stay Pending (M-5/roster-entry-missing; M-4 unknown on need-2 conditions; M-8 passes on the assertions).

A8. RESIDUAL LIMITS, OPEN POINTS, DECISIONS

L1. No absence proof: unheld later versions, removals or equivocations stay unseen; a pass means "uncontradicted by held evidence". Recommend until on G3 entries and a section 10 note.
L2. Anchored G2 is the issuer's flag (bp 3.3 provisional); confirm at M3.
L3. Under a roster X comes from levels; an understated body level is undetectable. Owner to confirm, or require offer terms with a roster (bp change).
L4. Task rosters: decide with Q6.
O1. f009-roster-negatives in M3: missing entry, unordered later version, placement conflict (Pending); role not held, lower grade, stale, grant to another key (Rejected); equivocation (Pending; Mismatch with --relied).
D-20 one record per entry, opaque roster digest. D-21 in force: the version named, never below history. D-22 freshness and superseding by placement only. D-23 the issuer records delegation only; the source grant names the acceptor.
