taskchain - DESIGN ADDENDUM v1.1: SEMANTICS OF THE FROZEN FORMAT

Status. Design addendum to DESIGN v4 and DESIGN-M3 answering the round-64b spec
review (six must-fix items). It changes no record, digest, fixture, report or
code. Each rule states whether the Go code already does it (file, fixture or
vector) or is a DECISION (text silent, or code differs; consequence stated).
Section 8 lists decisions; Section 9 names Appendix A. SPEC-v1.md 1.0.1
carries every rule inline; 1.0.2 resolves O-2 as option (c).

1. SEMANTIC VALIDITY AND BRANCH DERIVATION

1.1 Validity versus checks. Validity (SPEC 2.2) is three-valued and rests only
on the per-type rules; a failed check is a Rejected acceptance, never an
invalid record; an invalid record is never exit 4. The reported reason is the
first rule the code reaches: (i) after-closure (1.3); (ii) the type's rules in
2.2 order as the code tests them (internal/check/engine.go evalValidity);
(iii) roster stage B step 1 (roster-regressed, roster-digest-differs;
roster.go rosterRefValidity); (iv) cross-item, overriding all earlier results;
(v) history-missing, which only converts a would-be valid record to
undetermined. Conditional presence is schema-level,
not validity: offer body 4 required iff header 8 kind is 0; acceptance body 6
and 7 required when kind is 0; grant body target required on counts 1 and 2;
roster anchored only with grade 2; roster header kind 1 with issuer = signer
and empty prev; item "-" and terms digest zero only for binding, assertion,
roster; binding digest zero only in a binding; grant scope and target item ids
must be [A-Za-z0-9._:-]{1,64}. Violations are F09 or F11 (record.go
headerSemanticsErrors, validateBodySemanticsErrors; NOTES.md 15, 17, 23).
Binding "verifies" means non-zero digest, record held, digest
recomputed, type binding, signer = key, valid Ed25519 signature (engine.go
bindingCheck). Offer windows and time limits expire nothing; lifetime is a
standing failure in M-5 only.

1.2 Origins. An item exists once any non-standing record names it. No origin:
reporter is 64 zeros; positions and owner unavailable "unavailable: no
origin"; M-1 unknown M-1/origin-missing; offers undetermined
offer/origin-missing (derive.go derivePosition, engine.go ownerKey,
validOffer); exit 1 by position unavailable. An invalid origin makes positions
"unavailable: invalid origin" and exits 2 (origin is state-changing); terms
from its body still serve owner and terms lookup. Two origins: each origin
undetermined origin/multiple-origins, positions "unavailable: two origins",
M-1 and offers unknown M-1/multiple-origins and offer/multiple-origins.

1.3 Closures. Any non-standing record other than origin or binding whose
declared history holds a valid closure is invalid <type>/after-closure,
another closure included (engine.go hasAfterClosure). Competing closures on
incomparable branches are both valid. DECISION: "state" is the outcome of the
valid closure latest in the item's topological order (derive.go deriveState;
Kahn's order emitting the lowest digest first); consequence: an earlier
outcome is not shown, both stay valid, exit unchanged. State priority: that
closure's closed-satisfied, closed-unsatisfied or closed-abandoned; else any
valid completion gives "completed"; else a pending receiver gives "offered";
else "open". DECISION: an incomparable completion and transfer gives
"completed"; state alone never causes Mismatch.

1.4 Branch tips, positions, last common record. Counting acceptances: verdict
Accepted, or Mismatch on a 6.4(c) fork branch, or (final only) any step (1)
fork branch not Rejected; invalid acceptances are never tips (derive.go
derivePosition). Maximal tips are counted acceptances absent from every other
counted acceptance's history (no other counted acceptance has one in its
history). One maximal tip: kind "assignee", its signer.
Several: "candidates", keys the distinct signers sorted bytewise,
"last_common" the item's own record in every maximal tip's history with the
greatest topological index ("" when none). DECISION: the topological order,
never digest comparison, breaks a tie between several maximal common
predecessors. No tip gives the origin signer. Unavailable positions:
"unavailable: two origins", "no origin", "invalid origin", "alternate owner
unsupported in v1". Preconditions in validity and checks use the same
derivation without candidates: several maximal tips give unknown
position-undetermined (engine.go assigneeFromSet). "Marked branch" (2.2) is no
report field: DECISION, dependents are computed as if the Mismatch acceptance
counted (validOffer and checkM2 accept a Mismatch basis).

1.5 Fork Mismatch closes the offer; reliance Mismatch does not. An offer is
closed for the pending set by a valid refusal or release, by an Accepted
acceptance, or by a fork-branch Mismatch; a 6.4(a) reliance Mismatch leaves
the receiver pending and state "offered" (derive.go derivePending; NOTES.md
32; f009).

1.6 Excess refusal and class 1. Class is 3 on every Mismatch and 0 otherwise,
except 1 (derive.go applyClass1). Class 1 attaches only to the acceptance row
of the affected branch: an Accepted or Mismatch acceptance is class 1 when its
offer drew an excess refusal or release (invalid for after-closure,
offer-closed or already-accepted, or one of several answers to one offer), or
when an unanswered offer at a lower stage exists than this counting
acceptance (silence). Class 1 changes no verdict and no exit. No fixture
exercises it.

2. GRANT STANDING AND COVERAGE

2.1 Derived grants. The signer must be the source's signer or its grantee,
else fail source-signer-unauthorised (internal/grant/grant.go standing). Scope
only narrows: same item and terms, data subset, every derived act covered by
one source act (accept-role: absent source role covers all roles, else equal;
read: source level at least derived). One derived act cannot borrow coverage
from two source acts. The chain is evaluated at the same position and falls
with the source; a cycle is unknown source-cycle.

2.2 Withdrawals. Effective only when signed by the grant's signer (grant.go
withdrawalResult; 5.1). DECISION: a withdrawal by another key is a valid
standing record with no effect, not listed invalid, visible only in
scope.records. Positions: in the act's history, fail M-5/withdrawn; its own
history holding the act, no effect; any other held one is outside the act's
history, so its failure is an outside failure: Pending without reliance,
Mismatch with recorded reliance (grantQuery outside). Unordered withdrawals
without reliance are therefore Pending. Withdrawing a source fails the chain.
The "until M2" sentence of 5.2 is obsolete: all of 5.2 is evaluated.

2.3 Act to data, single counts, lifetime. Match: grantee = acceptor, signer =
offer signer, scope item and terms equal; a single allow target names item,
terms, stage, act 1 and acceptor, and any target present must so match; an
accept-role act covers the stage's role; each exposed digest is in scope data
with a read act at its level or higher (grant.go MatchesAct). A single refusal
bars exactly a target naming item, terms, stage, act 1 and acceptor anywhere
in the acceptance's history, whatever positive grant stands; its signature must
verify (SingleRefusalMatches). Single-use uses are other valid acceptances
citing the grant, matching its target, not Rejected or Pending: a use in the
act's history fails single-use-consumed, a use holding the act leaves this act
first, any other is Mismatch single-use-unordered, an unreadable use history
unknown use-history-missing (singleAllowResult). "Until" is placed only by
placements naming this act record, filtered by clock and point when present:
both sides unknown placement-conflict, after fail lifetime-expired, before
pass, none unknown lifetime-not-placed; kind 0 with clock or point unknown
lifetime-unplaced (lifetimeResult).

2.4 Several grants; empty lists. One positive grant must alone cover the
accept act and every exposed datum; two partial grants never pass jointly
(checks.go checkM5; MatchesAct). DECISION, observable. An empty disclosure
list is compliant; an empty loss fails M-5/loss; an empty exposed list is
allowed and needs no read act (checkCompliance).

3. ROSTER EVIDENCE

3.1 Used fields. A later version supersedes only when a used field differs
(roster.go rosterUsedEqual): principal, kind, node presence and node, grade,
source, anchored, each role name and level, each condition name, need and
value. Freshness and effective never are used fields: a later version
differing only there has no effect.

3.2 Conflicting assertions. Another pinned issuer's assertion on the same
subject differing in principal, kind, node presence or node contradicts it
(verifyAssertion; freshness not compared). DECISION: a contradicted assertion
is unknown for every use, never Rejected or Pending, both digests named;
consequence: the reader falls to other verified evidence or to unknown, never
to Mismatch on assertion conflict alone. A3's last sentence is narrowed.

3.3 Roster references and history. Header 8 names (issuer key, id, version,
version digest, entry name): an entry, not a record digest, so it adds no
record to the declared history of 3.5 (engine.go extractCitations walks
digests only). DECISION: "the entry is in the citer's history" means the
citer, or a record in its history, is signed by the entry's subject and names
that tuple (roster.go entryInHistory); consequence: only the subject's own
records carry an entry reference.

3.4 A4 exposed data. A roster offer carries no offer-terms, so A4's exposed
digests are the origin terms 13 envelope disclosure entries with material and
level (roster.go m5RosterAuthority, dataExposureLevel). Scope data must hold
each material with a read act at its level; a single allow target must name
item, terms, stage, act 1 and acceptor; the grant is own or derived. An empty
disclosure list needs no read act.

3.5 Mixed grade evidence (A5). Qualifying evidence: the entry the record
names, every verified assertion on the key (G3, never anchored). If any
qualifying evidence is verified, the lowest verified grade and its anchoring
decide; a below-floor verified grade fails M-8/floor-not-met even when other
held evidence is only unknown, and unknown qualifying evidence is ignored
(roster.go gradeEvidence). The verified binding (G1) is not combined with
entry or assertion grades and is consulted only when none of them is verified
and no entry for that tuple and no assertion for that key is held; a
held-but-unverified entry or assertion blocks the binding and yields unknown,
never fail. A verified binding passes only where the need is G1 (floor F at
most G1 and D G1); where more than G1 is needed it yields unknown
M-8/grade-evidence-missing, never fail. A binding that fails verification
fails with its binding reason (M-8/binding-invalid), not floor-not-met; a
missing one is unknown (M-8/binding-missing). With no verified qualifying
evidence and no passing binding the result is unknown
M-8/grade-evidence-missing. Thus a binding alone against a G3 need is unknown,
not fail: A5 and A11.5 agree (roster.go gradeEvidence; f005 binding-only above
G1 unknown; f009 3-grade fails on a verified entry grade 2). The origin floor
uses the same rule (origin/floor-not-met, origin/grade-evidence-missing;
engine.go validOrigin).

4. REPORT AND COMPARISON SEMANTICS

4.1 Comparison without --exchanged. With one or more -c reports,
per-acceptance M-7 runs in full whether or not --exchanged is given (m7.go
evalM7 never tests Exchanged when a report is held); only alignment depends on
it: -c without --exchanged gives alignment row unavailable M-7/not-exchanged
(computeAlignment; no fixture exercises it). With no report: --exchanged gives
unavailable M-7/report-missing, else deferred M-7/deferred.

4.2 Alignment has no item identifier. A row is (report, result, reason), one
per -c report by report number. It compares every selected item (all, or the
--item one): local position kind, local keys as a set, pending set as (role,
key), owner key and reason; last_common is not compared. Any difference fails
the row M-7/position-differs and exits 3; no field names the item. A report
whose authority is not "checked" gives M-7/report-suppressed. Item "pending"
is the final pending set only: there is no local pending field. OPEN (owner):
our side is the local pending set, the peer side its reported "pending".

4.4 Item outcome and check rows. "checks" always holds eight rows, M-1 to M-8;
"kind" is "verdict" or "unavailable", the latter exactly when "value" is
unknown or unavailable, so "bp 4.3 references" is never emitted; on pass,
"reason" is "" and "missing" []. M-7 values: pass, fail, deferred,
unavailable. There is no item "outcome" field: outcome is "state", acceptance
verdicts and the exit code; an alignment-only Mismatch appears only in the
alignment row and exit 3. "relying" lists bundle records validly citing the
acceptance, plus the acceptance itself when named by --relied. "invalid" and
"undetermined" sort by canonical encoding (reason, then record).

4.5 Scope and rows. "records" and "bodies" hold bundle records and trust .tcr
records (grants, withdrawals, assertions, roster entries, bindings); JSON
trust files appear only in "scope.trust", digest D("taskchain/v1/trust", path,
0x00, bytes) with path relative to the trust root (no "trust/" prefix) while
"file" is "trust/" plus that path (trust.go FileDigest; NOTES.md 29).
"comparisons" has a row per report and held acceptance, "item" in display form
(redacted: plus origin digest when hlevel exceeds --max-level), "report"
D("taskchain/v1/report", bytes).

4.6 Exits. 5: usage or I/O error, no report. 4: any format error (errors
listed; authority suppressed; diagnostic with --diagnose; exit still 4). Else
the highest of: 3, an acceptance Mismatch or an alignment failure; 2, a
Rejected acceptance or an invalid state-changing record, where state-changing
is exactly origin, offer, acceptance, refusal, release and closure; 1, a
Pending acceptance, an undetermined record, an owner with key "" and a reason,
or a position of kind unavailable (local or final); 0 otherwise. An invalid
completion, report or release-request alone gives 0 (report.go exitCode).

5. REASON CODES, DIAGNOSTIC CODES AND EXITS

5.1 Grammar. Every reason is RULE/slug: RULE is a record type name, M-1 to M-8,
ignored or merge; slug is [a-z0-9-]{1,32}. ignored/* and merge/* occur only in
"ignored" rows (ignored/not-record, ignored/trust-only, ignored/before-m3
recognised on input never emitted by v1.0.1, merge/corrupt-body,
merge/lower-signature-kept, merge/invalid-copy). Appendix A
(docs/SPEC-v1-codes.txt) is exhaustive: testdata/codes.txt plus those six and
four dynamically emitted codes codes.txt omits (origin/floor-not-met,
origin/grade-evidence-missing, M-8/floor-not-met, M-8/grade-evidence-missing;
seen in f005 and f009 expected reports). Check values: pass, fail, unknown for
M-1 to M-6 and M-8; pass, fail, deferred, unavailable for M-7, deferred
carrying M-7/deferred.

6. BYTE-LEVEL RULES

6.1 LEB128 and pack. Every LEB128 length is minimal unsigned, at most three
bytes: TLV field lengths, header length, body length, pack record count and
record lengths. Non-minimal or overlong is F10 at its first byte; truncated
header length F02, truncated body length or signature F03; header length 0 or
over 8192 F02 and body over 1 MiB F03 at the length start; overrunning length
F02 or F03; bytes after the body F04 at the first trailing byte (record.go
parseRecord, readFrameVarint; vectors negative-F02, F03, F04, F10). Pack
(7.1): "TCB1", count, then per record its length and the record file, records
sorted by recomputed digest ascending; F01 magic, F10 non-minimal, F03
truncated or overrunning, F12 duplicate digest, F08 out of order, F11 more
than 16383 records or a record too long, F04 trailing bytes
(internal/bundle/pack.go).

6.2 Nested digests exclude the enclosing TLV. Digest inputs are raw value
bytes: header bytes for S and the record digest, body bytes for the body
digest, the terms struct's untagged field sequence for D("taskchain/v1/terms",
...), the offer-terms struct's untagged field sequence for
D("taskchain/v1/offer-terms", ...), salt || material for material (record.go
TermsDigest; body.go EncodeTerms; vectors struct-terms, struct-offer-terms;
readers/py agrees).

6.3 Domains. Correcting 3.6: the record domain "taskchain/v1/rec/" + type name
and the body domain "taskchain/v1/body/" + type name carry the type name; the
terms, offer-terms, material, trust, report, fixture-seed and fixture-salt
domains do not and are separated by their own strings. DESIGN.md 3.6 carries
the same wrong sentence and is corrected with this addendum.

6.4 Error offsets. Offsets are bytes from the file start, or from the body
start for body internals; 0 for file-level codes. F05, F07, F08, F09: the
offending field or element tag byte. F06: the next field's tag or the
containing struct's end. F11: the field tag for schema range, kind, length
and list-count violations; the value's first byte for a text byte out of range
or an overlong uint. F10: the first differing byte on re-encode, the first
value byte for a leading-zero uint, else the first length byte. F12: the later
element's tag. F13: the tag of the field whose contents would exceed depth 8.
F14: the signature's first byte. F16: the body start.
F15, F17, F18, F19: 0 unless trust parsing carries a position (canon.go errAt,
schema.go FirstError; vectors negative-F05 to F13, F16; V-D9 F13 at 21;
NOTES.md 9).

6.5 Selection and phase order. Within one phase errors are chosen by lowest
offset, then lowest code (canon.FirstError). Phases run in this fixed order,
the first phase with an error deciding: framing (magic F01, header length
F02); schema-free decode of the header (tag order, kinds, minimal lengths,
sets, then depth F13); header schema and header semantic checks selected
together; signature (F14); body length framing (F03); body validation, in
which the digest (F16 at the body start), the schema-free decode of the body
and, when decoding succeeds, the body schema and semantic checks are selected
together by lowest offset, then lowest code; trailing bytes (F04). DECISION:
depth is enforced before any schema check on its container, so an F13 later
in the header or body is reported ahead of an earlier-offset schema error;
consequence: readers must follow the phase order, not merge phases by offset
(record.go parseRecord, canon.go Decode; NOTES.md 10).

7. OPEN (OWNER)

O-1. Alignment pending set. The report has one pending field (final); the code
compares our local pending set with the peer's reported final one (4.2).
Options: (a) keep this and the format for 1.0.1; (b) add "local_pending" in a
later format version and compare local with local. Recommend (a).

O-2. Origin floor and claim threshold. RESOLVED (owner option c, spec 1.0.2).
The origin floor, the claim threshold and the before-acting stop use one
predicate: below G3 means terms 13 envelope absent, or terms 11 names a
dangerous category with a person decider (engine.go validOrigin and
termsBelowG3; checks.go checkM4; before.go; readers/py check.py). Terms 8 grade
text is a plain field and is never compared; the claim record is required, and
its role and conditions checked, exactly when below G3. A typed grade enum
remains a possible later format change.

8. DECISIONS (new; D-1 to D-23 stand)

D-24 to D-42 are the DECISION items of sections 1 to 6 in order: closure
order; completion priority; no branch field; last_common tie; foreign
withdrawal; unordered withdrawal; single grant; empty lists; used fields;
assertion contradiction; roster references; A4 exposure; grade evidence; -c
without --exchanged; alignment item; check kind; phase order; terms digest
TLV; domain type name.

D-43 (resolves O-2; spec 1.0.2). Below G3 is one predicate: terms 13 envelope
absent, or terms 11 names at least one dangerous category with a person decider
(decider present). The origin floor, the M-4 claim threshold and the 6.8
before-acting stop all use it; terms 8 grade is plain text and never compared.

9. APPENDIX A

Appendix A is docs/SPEC-v1-codes.txt: the exhaustive reason code list, one per
line, bytewise sorted, ASCII, LF-terminated.
