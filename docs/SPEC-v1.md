taskchain - SPECIFICATION v1.0.0 (FROZEN)

Frozen normative specification of taskchain version 1.0.0. It is the merged text
of DESIGN v4 and the M3 addendum (roster evidence): the addendum's amendments
(A0) and rules (A1-A8) are folded into the sections they amend, each marked as
part of v1.0.0. No rule was changed at the freeze. The errata note in A7 fixes
the stage-floor wording of fixture f001: its terms floors are 2, 2, 3 and the
entries' grade 3 satisfies them. docs/DESIGN.md and docs/DESIGN-M3.md are kept
as historical documents only.

Change note. DESIGN v4 = DESIGN v3 plus the round-54 review fixes (three items) and, after the round-55 review, three further edits: item-wide alignment comparing readers' current positions (6.2, 6.6, f006 unequal-scope now Mismatch, exit 3); fixed collection order and pending entries per role (6.2); a bare value sequence counts as an implicit depth-1 struct (3.2). Touched: 1 (non-goals, glossary), 3.2, 3.9, 6.2, 6.3, 6.6, 7.3, 7.4, 8.2 (f006), 11 (D-19). Elsewhere only tightened for length; no rule changed. All else as v3.

1. GOALS, NON-GOALS, AUDIENCE, WORKED EXAMPLE, GLOSSARY

Goals. (1) Records for one item's history, binding statements and grants. (2) One canonical encoding, implementable from this text alone. (3) An offline checker working from records and local trust evidence alone, deriving the assignee or named candidates, the owner, and per-acceptance verdicts: M-1 to M-6 and M-8 pass, fail or unknown; M-7 pass, fail, deferred or unavailable. (4) Stand-alone: no dependency on a2a, agentstatus or any other project; no network; no trusted clock. (5) Deterministic: identical inputs give byte-identical reports.

Non-goals. No delivery, durable storage, roster formation, dispute judgement (P-4 to P-12), voting, described offers, cancellations or bids. No deciding of dangerous operations or human-only acts: if a party's bp 3.6 check 3 is yes below G3, taskchain writes an "outside the envelope" report and signs nothing further for that act. Reassignment, owner change and exception records are out of v1 (Q6).

Audience. Builders of agents that hand work on; a person checking who held an item; later projects feeding richer evidence.

Worked example: bp 1.2 at G3. H, A, B are principals of one fleet; each reader's trust evidence holds an issuer assertion per key. Records by bp step: r0 origin by H, org roster cited; r1 offer H->A, basis r0; r3 A accepts r1; r6 offer A->B, basis r3; r8 B accepts r6; r11 B's completion; r12 return, offer B->H at point "return", basis r8; r13 H accepts r12; r15 H's closure "satisfied", basis r13. Steps 2 and 7 (receipts) make no record; 4, 9, 14, 16 are bundle merges. This is fixture f001 (8.2).

Glossary (6.3 steps).
- Recorded reliance: the acceptance is in the declared history (3.5) of another valid record, or named by --relied.
- Local acceptance: Accepted by its local verdict (step (1): own bundle, no M-7), the value reports exchange.
- Counting acceptance: Accepted in the current step (local in (1), final in (3)); only it moves the assignee, closes its offer (M-6) or is a basis (M-2).
- Final acceptance: Accepted by its final verdict (step (3), with M-7), which decides position and exit code.

2. RECORD MODEL

2.1 Types. Item records: origin, offer (handover or return), acceptance (the only transfer record; carries the claim record), refusal, release request, release, completion, report, closure. Standing records: binding (4.1), grant, withdrawal (5), issuer assertion (4.2), roster entry (type 20, trust evidence only; A1).

2.2 Validity. A decoded, verified record is valid, invalid or undetermined by its rule at its position (over its declared history, 3.5). Invalid records are listed with the rule and count and close nothing. A rule needing a predecessor to count (a basis, an offer, a closure basis) fails if it is invalid or Rejected, and is unknown, not failed, if it is undetermined or Pending. Undetermined records are listed with the reason and move, close and settle nothing. On a Mismatch branch (6.4), dependents are judged as if its acceptance counted, marked "branch", settling nothing.
- Origin: one per item; signer is reporter and first assignee; terms digest matches the body; cited policies appear in terms 12 and match any reader pin; origin floor met (G1 in the envelope; G3 where terms name a dangerous category with a person decider or have no envelope; grade evidence per A5).
- Offer: signer is assignee by its basis (M-2); prior = signer; receiver differs; stage in range; a return names the owner and a point marked return.
- Acceptance: by the offer's named receiver; M-1 to M-8; within any lifetime a cited grant states; windows expire nothing.
- Refusal, release: by the named receiver, citing an offer open in its history (a release's request must be this offer's); closes the offer; the prior assignee stays. Release request: by the issuer; closes nothing.
- Completion, report: by the settled assignee; a report's point is a terms point, "completion" where terms are silent, or "outside-envelope". Neither moves anything; a completion claims a result, not its correctness.
- Closure: its basis (H 17) must be the qualifying record, else it is invalid. (a) By the owner: a valid report at a report point, or the Accepted acceptance of a return at a point marked return. (b) By the settled assignee after any transfers: its own valid completion, only where terms state no report points (empty list; silent terms mean a report at completion). A forged or unauthorised closure stops nothing; after a valid one no later act in its history counts.

2.3 Ownership. Derived, never stated: owner = reporter when terms 5 says so. Otherwise, under no roster the origin is invalid; under a roster the owner is "unavailable: alternate owner unsupported in v1", closure (a) is unavailable and no settled position is derived.

2.4 Rules 1 to 4. Rule 1: M-3, M-4, M-5, M-8; failure leaves the prior assignee; excess refusal or silence is a listed class 1 candidate. Rule 2: offer validity, M-2; receipts are not records (f003). Rule 3: one transfer record citing one offer (M-1), closed only by the named receiver (M-6). Rule 4: the prior assignee stays answerable while an offer is open; an open offer's receiver and a Pending acceptance's signer are pending parties (6.2); competing valid histories give candidates and Mismatch (6.4).

3. CANONICAL ENCODING ("TC1")

3.1 Framing. ASCII "TC1"; header length (LEB128); header (1 to 8,192 bytes); 64-byte signature; body length; body (at most 1 MiB; 0: withheld); nothing after. Header and body are untagged struct values.

3.2 Fields. Each field is a tag (1 byte: 1 to 127; 0 for list elements), a kind (1 byte), a length (unsigned LEB128, minimal, at most 3 bytes) and a value.

Kinds: 0 absent: length 0, the only encoding of an omitted optional field; 1 bytes: opaque, human text is UTF-8 here, uninterpreted; 2 text: 1 to 256 bytes of ASCII 0x20 to 0x7E; 3 uint: 0 to 8 bytes big-endian, no leading zero; 4 digest, 5 key: 32 bytes; 6 enum: 1 byte, values not listed in 3.3 out of range; 7 list: up to 256 elements tagged 0, all of one kind, sequences (L) ordered, sets (S) ascending bytewise by element encoding, unique; 8 struct.

Every schema field appears once, in ascending order; R fields are never kind 0. Depth: a header, a body or a bare value sequence (V-D8, V-D9) is an implicit depth-1 struct, and each struct or list inside adds 1. The maximum is 8, enforced by the schema-free value decoder (canon) before any schema check, so it binds every schema; no v1 schema reaches it (a terms stage condition is at depth 6, an envelope disclosure key set at 7). Errors: 3.10. Decoders re-encode and demand equality. Item: [A-Za-z0-9._:-]{1,64}.

3.3 Schemas. Notation: "tag name kind", R unless O; u uint, t text, b bytes, d digest, k key, e enum, s struct; zero = 32 zero bytes. Every level field is 0 to 3 (L0 to L3), every floor 0 to 4 (G0 to G4), every mark 1 supported, 2 declared, 3 unknown.

Types: 1 origin, 2 offer, 3 acceptance, 4 refusal, 5 release-request, 6 release, 7 completion, 8 report, 9 closure, 16 binding, 17 grant, 18 withdrawal, 19 assertion, 20 roster; 32 to 63 reserved (Q6).

Header: 1 v u (1); 2 type e; 3 item t ("-" for binding, assertion, roster); 4 terms d (zero for those); 5 signer k; 6 binding d (zero only in a binding: itself); 7 prev S d (empty only for origin and standing records); 8 roster s {1 kind e (0 none, 1 org, 2 task); 2 issuer k O; 3 id t O; 4 version u O; 5 digest d O; 6 entry t O; none present for 0, all for 1, 3 to 6 for 2}; 9 hlevel e (1 to 3: headers name a key, so never L0); 10 blevel e (0 to 3); 11 body d. Type fields from 16. Bodies: 1 salt b (16 bytes), then fields from 2.

- origin H 16 policies S s {1 id t; 2 version u; 3 digest d}. B 2 terms.
- terms: 1 identifier t; 2 salt b; 3 outcome b; 4 stages L s {1 role t; 2 conditions S s {1 name t; 2 need e (1 declared suffices, 2 verified); 3 value b}; 3 floor e}, at least one, indexed from 0; 5 owner s {1 kind e (1 reporter, 2 named); 2 key k O}; 6 same-authority b O; 7 change-permission e (0 none, 1 permission, 2 refusal); 8 grade t; 9 points L s {1 name t; 2 return e (0 no, 1 yes)} O (absent: silent; empty: none); 10 reassignment e (0 only); 11 dangerous s {1 categories S t; 2 decider k O}; 12 policies (as origin); 13 envelope s O {1 declarations (as offer-terms 6); 2 limits (as offer-terms 7; disclosure keys empty, meaning each offer's issuer and receiver)} (absent: outside the envelope, origin floor G3, no-roster branch unavailable); 14 refusal-allowance u; 15 overlap O (absent); 16 dispute t.
- offer H 16 kind e (1 handover, 2 return); 17 basis d; 18 prior k; 19 receiver k; 20 point t O (R on return). B 2 stage u (index into terms 4, out of range invalid; a return names the stage whose role the owner takes); 3 role t; 4 offer-terms O (R without roster, absent with one); 5 grants S d; 6 window s O {1 clock t; 2 point t}.
- offer-terms: 1 salt b; 2 task b; 3 outcome b; 4 role t; 5 points (as terms 9); 6 declarations s {1 to 5: E-1 to E-5, e (0 not declared, 1 compliant)}; 7 limits s {1 effort s {1 amount u; 2 unit e (1 minutes, 2 compute units); 3 includes-checking e (0 no, 1 yes)}; 2 time s {1 kind e (1 event, 2 advisory window); 2 clock t O; 3 value t}; 3 disclosure S s {1 material d; 2 level e; 3 keys S k}; 4 loss b}; 8 exposed S s {1 data d; 2 level e}; 9 end t; 10 dispute t; 11 retention t; 12 overlap O (absent).
- acceptance H 16 offer d. B 2 role t; 3 conditions S s {1 name t; 2 value b; 3 mark e; 4 evidence d O}; 4 permission s {1 source e (1 issuer grant, 2 org roster, 3 task roster); 2 grants S d}; 5 claim s O, R below G3 {1 role t; 2 conditions (as 3); 3 kind e (0 unknown, 1 human, 2 agent); 4 origin b O; 5 controllers b O}; 6 offer-terms d O and 7 checking e O, both R without roster (1: the receiver checks, E-5); 8 synthesis b O.
- refusal, release-request H 16 offer d. B 2 reason b O. release: the same plus H 17 request d O.
- completion H 16 basis d. B 2 result d; 3 criteria S t.
- report H 16 point t; 17 basis d. B 2 text b O; 3 refs S d O.
- closure H 16 outcome e (1 satisfied, 2 unsatisfied, 3 abandoned); 17 basis d. B 2 note b O.
- binding H 16 party t; 17 node t O. B 2 facts L of 6 s {1 value b O; 2 mark e; 3 evidence d O}: continuity, principal, instance, origin, human kind, permission.
- grant, withdrawal: 5.1; assertion: 4.2.

A1. THE ROSTER EXTRACT RECORD (type 20, "roster")

One record is one entry; an extract is the entries a reader holds for one (issuer, id, version). taskchain never forms the roster.

Header: 1 v 1; 2 type 20; 3 item "-"; 4 terms zero; 5 signer: the issuer key; 6 binding: the issuer's binding statement; 7 prev empty; 8 roster: kind 1, fields 2 to 6 present, issuer = signer; 9 hlevel (1 to 3); 10 blevel; 11 body. H 16 subject k; 17 principal t (human: plain id; agent: node/name); 18 kind e (1 human, 2 agent); 19 node t O.

Body: 1 salt b; 2 grade e (0 to 4, for the subject's binding); 3 anchored e O (1: anchored G2 under bp 3.3; only with grade 2); 4 roles S s {1 role t; 2 level e (highest data level receivable in that role); 3 conditions S s {1 name t; 2 need e (1 declared, 2 verified); 3 value b}}; 5 source d (zero: the issuer's own org authority, the TR-10 source; else a grant (5.1), A4 step 4); 6 freshness s O {1 clock t; 2 until t} (absent: in force until superseded); 7 effective s O {1 clock t; 2 point t} (where this version takes effect).

Header 8.5 is the issuer's material digest (3.4) of the full version; readers cannot recompute it and rely on each entry's signature. 8.6 names the entry.

Uniqueness. Canonical sets may hold distinct elements sharing a name. An entry holds at most one role per role name, and each role at most one condition per condition name; otherwise the record fails authentication (roster/duplicate-name). A version holds at most one entry per entry name and per subject (A3 stage C).

In a bundle, type 20 is ignored and listed (ignored/trust-only).

3.4 Digests. D(dom, x) = SHA-256(dom, 0x00, x), with dom in ASCII. Signing input S = "taskchain/v1/rec/" + type name, 0x00, header. The signature is pure Ed25519 (RFC 8032) over S. The record digest is SHA-256(S), signature excluded. Body: D("taskchain/v1/body/" + type name, body). Terms: D("taskchain/v1/terms", terms). Offer terms: D("taskchain/v1/offer-terms", offer-terms). Outside material (results, evidence, data): D("taskchain/v1/material", salt || material), the salt kept with the material.

Each body, terms, offer terms and material has its own 16-byte salt from crypto/rand (fixtures: 8.1). A salt hinders dictionary comparison only while withheld; disclosing a body discloses its salt.

3.5 Declared history. Signed predecessor references commit the signer to a declared causal history, not to everything it possessed, saw or knew. A record's history is itself plus the closure of prev and its typed citations (basis, offer, request, grants, sources), and the roster references (header 8 tuples) of its records (A3). M-2, M-5, M-6 and the Rejected/Mismatch split use the acceptor's history: what it cited, not what it knew. Citing another item's record invalidates the citer. Two origins for one item make positions "unavailable: two origins". A differing terms digest fails M-1. A cycle (a SHA-256 collision) is a format error. A missing ancestor leaves dependent checks unknown. A legitimate later transfer never invalidates the acceptance it cites.

3.6 Domain separation. The type name is in every domain, so an offer's signature never verifies as an acceptance, nor a body as a header. Safety against transport signatures is claimed only after checking the transport's actual signing input, before any a2a key signs (M2).

3.7 Disclosure. Headers are at least L1, higher where they reveal more; a body may be withheld (6.7).

3.8 Canonical JSON (drafts, reports, trust files): UTF-8; keys sorted bytewise, unique; no whitespace; escape only quote, backslash and controls (\u00xx); integers only, no null or booleans; lowercase hex; arrays in schema order, records by digest; final LF. Reports state their level; --max-level redacts (6.2).

3.9 Vectors. Seed (RFC 8032 test 1) 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60, key d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a.

V-1 refusal body, salt 00 to 0f, no reason: 010110000102030405060708090a0b0c0d0e0f020000; digest 3d670f6a2cf8dcd049d310248223ae99f092f120f30d6742b926e38cd636ccef.

V-2 refusal header (259 bytes): v 1; type 4; item "f-vec"; terms 32x11; signer the key; binding 32x22; prev {32x33}; no roster (08081301060100020000030000040000050000060000); hlevel 1; blevel 1; body V-1; offer 32x44. Record digest 0418bc16a77b23239476f9806fee494b3c62bd82cc734d19f264b22105dc1415; signature 4eeef276bd2197ab8916286811d02a82572b9db213a06b0316d838ede3d0c5c51133616f841886b6f279846462b1adb80c6b76ac366f03be94c494f30a9f6608; file 544331 8302 header signature 16 body.

V-D8 (24 bytes, valid) and V-D9 go bare to the schema-free decoder (3.2), without framing or schema. V-D8: 010815 010812 01080f 01080c 010809 010806 010803 010300, seven structs nested under tag 1 around tag 1 uint 0. V-D9: 010818 then V-D8; F13 at offset 21.

testdata: one vector per type and struct, one negative vector per format code (3.10), V-D8 and V-D9.

3.10 Diagnostics. Format codes (exit 4): F01 magic; F02 header length; F03 signature or body length, overrun; F04 trailing bytes; F05 to F08 unknown, missing, repeated, misordered tag; F09 wrong kind; F10 non-minimal; F11 out of range; F12 set disorder or duplicate; F13 depth; F14 invalid signature, no valid copy; F15 file name not the digest; F16 body not matching header 11; F17 history cycle; F18 malformed trust input; F19 malformed comparison report.

A decoder stops at a file's first error (lowest offset, then lowest code). Reports sort errors by file path bytewise, then offset, then code.

Reasons for invalid and undetermined records and for check values are codes "RULE/slug": RULE is a record type or M-1 to M-8; slug is [a-z0-9-]{1,32}, for example M-5/no-positive-grant. testdata/codes.txt is the normative list for v1.

4. KEYS AND BINDING STATEMENTS

4.1 Binding statement: type "binding", signed by the key it binds: "key k is party x on node n under roster r, version v". Header 6 is zero and it needs no item or prev, so it may precede the origin. Each fact (continuity, principal, instance, origin, human kind, permission) carries a value and a mark: supported (citing evidence by digest), declared, or unknown. Supported counts only when the checker holds and verifies the evidence. Cited but not held, it meets a "declared" need and leaves a "verified" need unknown, naming the evidence; held but failing or insufficient, it fails. A "verified" need marked declared or unknown fails (M-4).

A6. SUPPORTED MARKS

4.1 stands. From v1.0.0 a mark's evidence digest may name an entry or assertion, supporting only what it states: principal and human kind (H 17, H 18), permission (a role in the entry), a stage condition (same name and value at need 2; need 1 meets only a declared need). Continuity, instance and origin (O-1, N-10): citing one fails. Other evidence stays unknown in v1.

Verified: held, passing A3 for the marker's key, same value. Failed, any need: held but failing stage A, a different value, placed stale, or contradicted within the marker's history. Supersession (A3 step 3) is outside the marker's history in every case, even when a placement establishes it: unknown when unordered, failed (Mismatch) under reliance, Pending otherwise; it never makes the mark Rejected. Unknown (not held, unpinned, unplaced, unordered, contradicted outside the history): it meets a declared need and leaves a verified need unknown, naming the digest.

Bytes compare exactly, unnormalised: principal fact = the ASCII bytes of H 17; human-kind fact = one byte, 0x01 human or 0x02 agent, equal to H 18; permission fact = the ASCII bytes of one entry role name; condition value = the entry condition's value.

4.2 Issuer assertion (trust evidence only), type "assertion", signed by a pinned issuer key: H 16 subject k; 17 principal t (human: plain id; agent: node/name); 18 kind e (1 human, 2 agent); 19 node t O; B 2 freshness s O {1 clock t; 2 until t}. The fleet coordinator signs each principal's kind; taskchain reads a verified roster extract or such an assertion (Q3) and issues none.

A2. WHAT AN ENTRY STATES

"Key k is principal p of kind h (on node n), at grade g; it holds roles R, each up to data level l with conditions C, by authority s, fresh until u on clock c, as entry e of roster (i, id, v, d)." It states all an assertion (4.2) states. A condition's need is the highest need the entry meets for it: 2 is the issuer's attestation, 1 a declaration the issuer relays unchecked.

Item records and bindings name their signer's entry.

4.3 Key rules. Ed25519 (Go crypto/ed25519), seeds from crypto/rand. Key file: "taskchain-ed25519-seed-v1", hex seed, mode 0600, refused if others can read it. Small-order keys and non-canonical signatures are rejected. Rotation: a new binding statement; old keys are never restored.

Key file version 2 (passphrase-encrypted, v1.0.0). Exactly seven ASCII LF-terminated lines: `taskchain-ed25519-seed-v2`, `kdf pbkdf2-hmac-sha256`, `iter <decimal>`, `salt <32 lowercase hex>`, `cipher aes-256-gcm`, `nonce <24 lowercase hex>`, `ct <96 lowercase hex>`. The salt is 16 random bytes per file, the nonce 12 random bytes, and `ct` is AES-256-GCM over the 32-byte seed (48 bytes including the 16-byte tag) with the first six lines (including the LF after the nonce line) as associated data. The 32-byte AES key is PBKDF2-HMAC-SHA256 of the passphrase and salt; keygen writes 600000 iterations and readers accept 100000 to 10000000, rejecting any other kdf, cipher or count. Version-1 plaintext files remain readable. The passphrase is supplied only through a file (`-passphrase-file FILE` or `TASKCHAIN_PASSPHRASE_FILE`), never on the command line; a wrong passphrase fails closed. Files are mode 0600 and the permission rule of 4.3 applies.

4.4 a2a keys. A party may use its a2a agent signing key (pinned per agent in nodes[].agent_keys; one node per agent) or a separate party key; the fleet may require agent keys. Human principals have their own sign_key. Every record cites a binding statement either way; key possession alone establishes neither kind nor permission. Reused keys stay under a2a custody, used through the signing interface with distinct domains.

5. GRANTS AND THE ENVELOPE

5.1 Records, signed by the granter.

grant: H 16 grantee k; 17 count e (1 single allow, 2 single refusal, 3 standing); 18 source d (zero: own); 19 revocation e (1 withdrawal record); 20 lifetime s {1 kind e (0 none, 1 until); 2 clock t O; 3 point t O}. B 2 scope s {1 item t; 2 terms d; 3 acts S s {1 act e (1 accept role, 2 read data); 2 role t O; 3 level e O}; 4 data S d}; 3 target s O, R on single counts {1 item t; 2 terms d; 3 stage u; 4 act e; 5 key k}.

A target names the act, not a record digest, so an offer may cite a single-count grant signed before it without a digest cycle. Positive grants: single allow, standing.

withdrawal: H 16 grant d; B 2 reason b O.

5.2 Standing at an act's position. Signature and granter binding verify.
- "Own": the granter issued the offer and the data is its own (exposed L0 or L1).
- Derived: the source stands at the same position, scope only narrows, and it falls with the source.
- Withdrawals. Of the grant or a source, in the act's history: fail. One whose own history holds the act: no effect. Any other held (bundle or trust): from M2 a conflicting branch, Mismatch where relied on; at M1 standing is unavailable (M-5 unknown).
- Single allow: used by the first counting act that matches its target and cites it; a non-counting citation uses nothing. Later citations holding that use fail; unordered uses are Mismatch.
- Single refusal: in the act's history it bars exactly its target, whatever standing grant exists, and fails as permission.
- "Until" is placed only by reader placement statements, else unknown; expiry moves nothing.
- Unknown standing of a grant or source is unknown, never a pass.
- Until M2 only standing own-source grants without lifetime are evaluated; anything else makes M-5 unknown ("unsupported before M2").

5.3 Envelope (no roster, in M-5): values, not presence.

Compliant: E-1 to E-5 each 1; exposed data L0 or L1; E-6: effort above 0 with includes-checking 1, time an event or an advisory window on a named clock, disclosure naming material, levels L0 or L1 and keys exactly issuer and receiver, acceptable loss stated; overlap absent.

Agreeing with the item terms (terms 13 absent: fail): the stage's role; points and dispute as terms 9 and 16; the envelope's declarations and loss; effort in the envelope's unit and includes-checking, amount not above it; the envelope's time kind, clock and value; each disclosure entry's material and level in the envelope.

Each party checks its own limits from its own records and stops there; declarations prove neither compliance nor a correct result (E-5).

6. THE CHECKER

6.1 Input: a bundle; the reader's trust evidence (7.2; G1 needs policy pins; missing means unknown); optional comparison reports (6.6). Trust evidence is never merged or inferred from a bundle or report.

6.2 Output: one canonical JSON report (3.8). Every object has exactly the keys listed, always present; a key without a value holds "" or []; no null. Keys and digests are 64 lowercase hex; reasons are codes (3.10), "" only on pass; "v", "level", "offset", "class" are integers; other values are the lowercase strings shown.

Top level: "v" 1; "authority" (checked, suppressed, diagnostic); "level"; "scope" {"records", "bodies" (body held), "trust" [{"digest","file"}], digest D("taskchain/v1/trust", path, 0x00, bytes)}; "errors" [{"code","file","offset"}]; "ignored" [{"file","reason"}], reason ignored/not-record, ignored/before-m3, ignored/trust-only or a merge code (merge/corrupt-body, merge/lower-signature-kept, merge/invalid-copy); "comparisons" [{"acceptance","item","reason","report","result"}], a row per report and held acceptance, "report" D("taskchain/v1/report", its bytes), "result" pass, fail or unavailable (6.6); "alignment" [{"report","result","reason"}], one row per report (6.6); "items". Files are "bundle/", "trust/" or "report/N" (N the -c position, from 1) plus the path under that root. Collections are arrays in a fixed order: "records", "bodies", "missing" and "relying" are digests ascending; "keys" ascending bytewise; "errors" and "ignored" by file then offset; "comparisons" by report number then acceptance digest; "alignment" by report number; "pending" by role (receiver first, then acceptor), then key, then record digest. A party that is both an open offer's receiver and a Pending acceptor appears twice, once per role.

Item: "id"; "reporter"; "owner" {"key","reason"}; "local", "position" (6.3), each {"keys","kind" (assignee, candidates, unavailable),"last_common","reason"}; "pending" [{"as","key","record"}], "as" receiver (record: the open offer) or acceptor (record: its Pending acceptance); "state" (open, offered, completed, "closed-" plus outcome); "invalid", "undetermined" [{"reason","record"}]; "acceptances" [{"after" (a position, 6.3 (1)), "checks" [{"check","kind","missing","reason","value"}], "class" (0, 1, 3), "local", "record", "relying", "verdict"}]. Verdicts: accepted, pending, rejected, mismatch; check values as in 1 Goals (3). "missing": digests of records, bodies or evidence named; "kind": bp 4.3 references, verdict or unavailable. Unavailable: a position has keys [] and a reason, an owner key "" and a reason.

Redaction, --max-level L (1 to 3; "level" is L, default 3): reports carry no body content and no record text but item ids. An id whose origin hlevel exceeds L reads "redacted:" plus the origin's record digest, and comparison matches it in that form; keys and digests are L1, always shown.

Suppressed and diagnostic reports keep every top-level key. Suppressed: "items" and "comparisons" []. Diagnostic (--diagnose): both derived without the files in "errors"; non-authoritative.

Ordering: items by id; digests and keys bytewise; errors per 3.10; other object lists by canonical encoding; checks M-1 to M-8.

6.3 Derivation, in three steps; no step reads a later one.
(1) Local. Validate (2.2); evaluate M-1 to M-6 and M-8; find forks (acceptances valid on their own histories, none in another's). Local verdicts follow 6.4 without M-7. The reporter starts as assignee. A locally Accepted acceptance makes its signer assignee from signature; a Pending one lists its signer as pending. Forks give candidates among all branch tips, with their last common record. Owner per 2.3. An acceptance's "after" is this derivation over its declared history alone.
(2) Compare: M-7 per acceptance (6.6), from step (1) values only.
(3) Final. In history order (topological, ties by digest), validity (2.2), M-2 and M-6 are re-evaluated on predecessors' final verdicts; other checks keep step (1) values, M-7 its step (2) value; verdicts by 6.4. An acceptance made Pending by M-7 thus leaves its dependents unknown. "position" is re-derived from final verdicts as in (1), keeping every candidate branch of (1), Mismatch included, and all completed and closed branches.

6.4 Precedence (bp 4.2), applied in this order; the first that holds decides.
1. Mismatch (class 3): (a) recorded reliance and a check fails on records outside its history; (b) M-7 fails; (c) the acceptance lies on one of several independently valid branches that no history orders, even when M-7 passes.
2. Rejected: a check fails on the acceptance or its history (a knowingly late acceptance included).
3. Pending: a check is unknown; M-7 is unavailable; or a check fails only on records outside its history, with no recorded reliance.
4. Accepted: M-1 to M-6 and M-8 pass, and M-7 passes or is deferred.

6.5 Checks.
- M-1 (headers; offer terms from bodies): item and terms digest equal the offer's and origin's; the offer is held (else unknown); without roster, the acceptance's offer-terms digest is the offer's.
- M-2: the offer is valid; its basis is the origin or an acceptance that counts in the acceptor's history and made the issuer assignee, with nothing in that history having moved the work away first. Offer or basis undetermined, or basis Pending: unknown.
- M-3 (headers): acceptance signer = offer receiver.
- M-4 (bodies): role equals the offer's and its stage's; every stage condition is present with the required value; marks per 4.1 (a "verified" need under no roster always fails); below G3 the claim record matches role and conditions.
- M-5, no-roster branch (decides alone). All must hold: offer terms compliant and agreeing (5.3), their digest cited by the acceptance with checking 1; permission source 1, and the acceptance's grants equal the offer's; at least one positive grant standing (5.2) from offer signer to acceptor, for this item, terms and stage, accepting the stage's role (none: fail), with a read act covering each exposed digest at its level; no single refusal of the act in its history; both bindings verified; cited policies matching reader pins (none: unknown) at the origin's version.
- M-5, roster branch: A4 (with A3 entry verification and A2 entry meaning).
- M-6: the offer is open in the acceptor's history: no valid refusal or release by its receiver, no other counting acceptance, no valid closure. Such a record undetermined: unknown.
- M-8: offering floor: the issuer's binding meets G1 without roster, the stage floor with one. Accepting floor: the higher of that and the data-level floor for the highest level exposed or disclosed (L0, L1: G1; L2: G3 or anchored G2; L3: G3; bp 3.3, provisional). Grade evidence for a key, also deciding the origin floor (2.2), is A5; without a roster a verified binding suffices only at G1.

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

6.6 M-7. Agreement is compared, never asserted. "-c REPORT" (repeatable) supplies peers' reports; "--exchanged" declares that records were exchanged. Per acceptance a held and report R:
- Neither: deferred (before exchange, absence is expected).
- --exchanged without reports, or R not "checked" or lacking the item: unavailable (M-7/report-missing, M-7/report-suppressed, M-7/item-missing).
- Common evidence: records in both scopes, less any whose body only one holds. If a or any record of its history is not common, a is a suffix acceptance: unavailable (M-7/outside-common).
- Else a is in the common prefix, decided by the common evidence: pass if R gives a the same local verdict, "after" and owner; else fail (M-7/differs).
Combined, in report digest order: any fail gives fail; else any unavailable, unavailable; else pass. After exchange, missing or incomparable evidence never passes. Trust scopes are listed, not compared, so a difference traced to trust evidence still fails, visibly.

Item alignment (bp 4.2). Separately from per-acceptance M-7, the checker compares the readers' current local positions (6.3 (1)) for the item: the position kind and keys, the pending set (role and key) and the owner. An "alignment" row per report records pass when both sides give the same kind, keys, pending set and owner; fail (M-7/position-differs) otherwise; unavailable when a report is missing or suppressed, or --exchanged is absent; combined in report number order like M-7. Per-acceptance verdicts are unchanged by this row, but a failed alignment makes the item's outcome Mismatch (exit 3) under bp 4.2: a reader holding only r3 and a reader also holding a valid r8 must not both see everything passing while one names A and the other names B.

6.7 Availability. Header-verifiable references (bp 4.3 (i)): each citation resolves to a held record of the right type, item and terms; ordering; M-3; M-1 except the offer-terms digest, which needs both bodies. M-2 and M-6 also need each predecessor's validity (the basis acceptance, a refusal, release or closure); resting on a withheld body or missing evidence, they are unknown, naming it. Bodies: M-4, M-5; bindings: M-8. A withheld body leaves unknown only the checks needing it, directly or through a predecessor.

6.8 Before acting (M2, bp 3.6). Before blocks unless:
1. the caller is the settled assignee, or holds the role;
2. it holds the permission with the evidence that blueprint section 3.3 requires for that act, each authorisation's standing established under design section 5.2;
3. the category is resolved by the cited policy (unstated: unknown).

Below G3 a dangerous or human-only act stops: sign refuses and offers an "outside-envelope" report. Unknown required evidence or standing blocks.

7. INTERFACES

7.1 Bundle and merge. "records/" holds one file per record, named by lower-hex record digest plus ".tcr"; a name differing from the recomputed digest is a format error. Other files (receipts, protocol states, notices, any "trust/") are ignored and listed.

Merge is union by recomputed digest, removing nothing. Per digest: a body matching header 11 replaces a header-only copy; a non-matching body is corrupt, dropped and listed; of two valid signatures the bytewise lower stays, the other listed; an invalid signature is dropped beside a valid one, else it is a format error. Merge copies no trust evidence or reports. A corrupt body with a valid header is recoverable only by merge, which keeps the header-only copy, checked as withheld; check, verify and show report F16 (exit 4). Pack (M2): "TCB1", count, length-prefixed records by digest; duplicates are malformed.

7.2 Trust evidence: a directory containing issuers.json {"issuers":[{"key","name"}]}; policies.json {"pins":[{"digest","id","version"}]}; placements.json {"placements":[{"clock","point","record","side"}]}, side "before" or "after"; assertions/, grants/ (grants and withdrawals) and rosters/ (type 20 roster entries and issuer bindings; A1, A3), each holding .tcr files named as in 7.1. JSON is canonical (3.8); a missing file is empty; anything else, or anything malformed, is F18.

7.3 CLI, M1: digest, show, verify, check BUNDLE [-t TRUST] [-c REPORT]... [--exchanged] [--item ID] [--relied D] [--max-level L] [--diagnose], merge, build FIXTURE (test seeds only), vectors. M2 adds keygen, bind, sign, grant, withdraw, pack, unpack. Drafts are JSON; only the encoder makes canonical bytes. No network, no clock.

7.4 Exit codes.
- 5: usage or I/O error, no report.
- 4: a format error in any input; errors listed; authority "suppressed" (--diagnose: "diagnostic", non-authoritative items; 6.2).
- Otherwise the highest of: 3 Mismatch; 2 Rejected acceptance or invalid state-changing record; 1 Pending, an undetermined record, or owner or position unavailable; 0 no acceptance, offer awaiting answer, or all Accepted.
- verify: 0, 4 or 5.

7.5 Packages: canon, keys, record, bundle, trust, grant, check; pure functions, no global state. 7.6 Citation: 3.5.

8. TEST VECTORS AND FIXTURES

8.1 Layout: testdata/vectors/; testdata/codes.txt; testdata/fixtures/fNNN-slug/ (README, keys/, readers/NAME/STEP/{bundle,trust}, expected/NAME-STEP.json). Seeds and salts derive from names, so fixtures rebuild byte-identically. Party seed: D("taskchain/v1/fixture-seed", fixture, 0x00, party), reused by a second key instance. Salt: the first 16 bytes of D("taskchain/v1/fixture-salt", fixture, 0x00, record label as in the README, 0x00, field), field "body", "terms", "offer-terms" or "material:NAME".

8.2 Fixtures.
- f001-ordinary-g3 (bp 1.2): section 1's records; from M3 as A7.
- f002-v42-enquiry: empty bundle; exit 0.
- f003-v55-receipt: origin, offer H->A, receipts "accepted" and "processed", state "completed", deletion notice: ignored, listed; offer awaiting answer; exit 0.
- f004-g1-transfer (bp 2.5.5): compliant, agreeing offer terms; H's own standing grant cited by offer and acceptance; L1 exposed; pinned policy. Accepted; assignee A; owner H; M-7 deferred; exit 0.
- f005-two-readers: X exposes L2 (M-5 fails, M-8 unknown: Rejected). Y's acceptance body is withheld (M-3 pass; M-1 offer-terms digest, M-4 and M-5 unknown: Pending). Readers R, S: identical reports; exit 2.
- f006-conflicting-acceptance: A (assignee by r3) offers to B (r6); a second instance of A's key, its history omitting r6, offers to C (r6c); B accepts (r8), C (r8c); B completes (r11). Trust is equal.
  - Unexchanged: X holds r0, r1, r3, r6, r8, r11; Y r0, r1, r3, r6c, r8c; all bodies. Each Accepted, M-7 deferred, exit 0.
  - X with -c Y's report and --exchanged: common evidence r0, r1, r3, standing records. r3, in the common prefix, has Y's local Accepted, after "assignee A", owner H: M-7 pass, final Accepted. r8: r6 not common, M-7 unavailable (M-7/outside-common), final Pending; r11 undetermined. X's position: assignee A, pending B (receiver, r6; acceptor, r8); Y's: assignee A, pending C (receiver, r6c; acceptor, r8c). Alignment fails (M-7/position-differs): outcome Mismatch, exit 3; r3 stays Accepted. Y with -c X's and --exchanged: symmetrical.
  - X with --exchanged alone: M-7/report-missing, so r3 and r8 Pending, r6 and r11 undetermined; assignee H; pending A, B; exit 1.
  - Merged: X' and Y' hold equal records, bodies and trust. Each with -c the other: all in the common prefix, M-7 passes (candidates B, C; last common record r3; owner H), yet r8 and r8c are Mismatch by 6.4 (c); r3 Accepted. Both candidates and B's completed branch kept; exit 3.
- f007-single-use (M2, V68 analogue): H's single allow g1 to A for stage 0. r1 offer H->A citing g1; A refuses (r2): nothing used. r3 offer citing g1; A accepts (r4): Accepted, g1 used; exit 0. Variant X: a second instance of H's key, its history omitting r3 and r4, offers r5 citing g1; A's acceptance r6 holds r4: M-2 and M-5 fail, Rejected, assignee A; exit 2. Variant Y: r6 does not hold r4: unordered uses on a fork, both Mismatch; exit 3.
- f008-single-refusal (M2, V69 analogue): H's standing grant g1 and single refusal g2 of A's stage-0 acceptance, both in r1's history; r1 cites g1. A accepts (r2): M-5 fails although g1 stands; Rejected; assignee H; exit 2. Offer and acceptance citing only g2: no positive grant; Rejected; exit 2. g2 targeting key C instead: Accepted; exit 0.
- f009-roster-negatives (O1, M3): missing entry, unordered later version, placement conflict (Pending); role not held, lower grade, stale, grant to another key (Rejected); equivocation (Pending; Mismatch with --relied).

A7. FIXTURE f001 FROM M3

Errata (v1.0.0). The M3 addendum said "every stage floor is G3"; the f001 terms floors are 2, 2, 3 (G2, G2, G3), and the entries' grade 3 satisfies them. The corrected wording is used below; no record or expected report changes.

Section 1 stands: each reader holds an issuer assertion per key. No record changes or is re-signed (D-13).

Roster: kind 1; issuer K_C, the fleet coordinator's key (party "coordinator", seed per 8.1); id "fleet"; version 1; digest the material digest, salt per 8.1 (label "roster", field "material:roster"), of the canonical JSON (3.8) {"entries":[{"body","entry"}],"id":"fleet","issuer","version":1}, entries A, B, H in order, "body" each entry's header 11 digest. Item records name version 1 and their signer's entry: r0, r1, r13, r15 "H"; r3, r6 "A"; r8, r11, r12 "B". Acceptances r3, r8, r13 have body 4 source 2 and no grants.

"build f001" writes each reader's trust (since M1; before M3 listed ignored/before-m3):
- rosters/: b_C, K_C's binding (party "coordinator", header 8 kind 0, facts unknown); E_H (H, human, role owner), E_A ("node1/A", agent, node "node1", analyst), E_B ("node1/B", agent, node "node1", reviewer). Each entry: header 6 b_C, hlevel 1, blevel 1; grade 3, not anchored; role level 1; source zero; no freshness or effective point; its role's stage conditions at need 2 with the terms' values; body salt labels E_H, E_A, E_B.
- assertions/: one per key by K_C, matching its entry, no freshness.
- issuers.json pins K_C ("coordinator"); policies.json pins exactly the origin's cited policies; placements.json empty.

All f001 records have hlevel 1 and blevel 1 and terms 13 is absent, so X = L1, D = G1; the stage floors are 2, 2, 3 (G2 analyst, G2 reviewer, G3 owner), and the entries' grade 3 satisfies them. Party bindings mark principal, human kind and permission supported, citing the party's entry, the rest unknown; acceptances mark each need-2 condition supported, citing the signer's entry. Seeds and salts derive from names, so M1 signed r3, r8 and r13 over these digests: the acceptances already carry them; M3 changes only the reader.

Minimum per check: origin E_H; r3 E_H, E_A; r8 E_A, E_B and r3's; r13 E_B, E_H, r3's and r8's; each with b_C, assertions and pins. Readers H, A, B hold it all at every step.

Expected, replacing "Before M3": r3, r8, r13 Accepted (M-5, M-8 pass; M-7 deferred); every other record valid; nothing undetermined, invalid or ignored. Assignee B after step 9; after step 15 (reader H; A and B after 16) "closed-satisfied", owner H, no pending parties; exit 0. Without rosters/ acceptances stay Pending (M-5/roster-entry-missing; M-4 unknown on need-2 conditions; M-8 passes on the assertions).

8.3 Criterion. M1: two runs of one implementation on identical evidence give byte-identical reports; "vectors" fails on any difference. From M4 a reader written from this document alone must pass every vector and report.

9. MILESTONES

Each ends with an owner review stop (bp 7).

M1, offline checking: the standalone specification; canon, parsing, bundle, merge, bindings, own-source standing grants, check (roster branches unknown), vectors, f001 to f006 with expected reports. Records come only from fixtures; unsupported authorisation features are unknown or invalid, never accepted.

M2: production signing and key management (a2a reuse after 3.6's check); full grant lifecycle; Before and the outside-envelope report; pack; f007, f008.

M3, the G3 path: assertions or roster extracts, supported marks, roster branches of M-5 and M-8; f001 Accepted.

M4: fuzzing; the independent second reader; encrypted keys; frozen specification; publication only by the owner's decision (Q1).

10. SECURITY NOTES

A bundle proves signatures, integrity (A-1) and what each signer cited: at G1, acceptance of a named offer on stated terms under the issuer's own grant; at G3, the issuer's binding of key to principal and kind. It does not prove one holder per key (O-1), absence of other branches, declared kind or origin (N-10), attention (N-8), time, kept limits or correct results. Fail closed: format errors suppress positions; nothing unsupported passes; reports show digests and keys, not bodies.


A8. RESIDUAL LIMITS, OPEN POINTS, DECISIONS

L1. No absence proof: unheld later versions, removals or equivocations stay unseen; a pass means "uncontradicted by held evidence". Recommend until on G3 entries and a section 10 note.
L2. Anchored G2 is the issuer's flag (bp 3.3 provisional); confirm at M3.
L3. Under a roster X comes from levels; an understated body level is undetectable. Owner to confirm, or require offer terms with a roster (bp change).
L4. Task rosters: decide with Q6.
O1. f009-roster-negatives in M3: missing entry, unordered later version, placement conflict (Pending); role not held, lower grade, stale, grant to another key (Rejected); equivocation (Pending; Mismatch with --relied).
D-20 one record per entry, opaque roster digest. D-21 in force: the version named, never below history. D-22 freshness and superseding by placement only. D-23 the issuer records delegation only; the source grant names the acceptor.

11. DECISIONS

D-1 TLV, not CBOR or JSON. D-2 digest excludes signature. D-3 citations fix a declared history, not knowledge. D-4 independent salts. D-5 "no roster" positive. D-6 named offers, one transfer record. D-7 owner = reporter. D-8 assertions in taskchain format. D-9 org rosters from M3. D-10 expiry only by placement. D-11 M-7 compares reports; merge never deletes. D-12 exits follow precedence. D-13 1.2 fixtures never re-signed. D-14 unsupported means unknown. D-15 explicit reliance. D-16 local, then compare, then verdicts. D-17 three-valued validity. D-18 targets name acts, not digests. D-19 M-7 per acceptance; deferred only before declared exchange. D-20 one record per entry, opaque roster digest. D-21 in force: the version named, never below history. D-22 freshness and superseding by placement only. D-23 the issuer records delegation only; the source grant names the acceptor.

12. OPEN QUESTIONS

Q1. Publication: bp 7 says "no publication", yet this is to be public. Recommend private until the owner lifts the line (over specification only, or from M1); asked at the M1 stop.

Q2. Party keys: recommend allowing pinned per-agent keys or separate party keys, one binding statement either way, never a shared node key as identity; bp 3.2.4 stands.

Q3. Person kind offline: recommend a verified roster extract or a coordinator-signed assertion (principal, key, kind, roster version, freshness), fixtures first; outside the fleet kind stays unknown, and rule 6 also needs authority and decision evidence.

Q4. Receipt names (f003): accepted, processed, outcome, rejected, expired; blueprint 5.2 to be fixed.

Q5. Roster timing: D1 defers the roster branch, yet its G3 milestone needs roster evidence; recommend org extracts at M3.

Q6. Reassignment, owner change, exceptions: recommend a separate rules project; types 32 to 63 reserved.

Q7. Terms salt hides low-variety terms but blocks re-digesting unsalted copies; recommend required.

Q8. Reader placement statements: keep, listed, so readers differ visibly.

13. NOTES FOR THE BLUEPRINT (not edited here)

B-1. bp 3.5 and 4.2 (M-2, M-5, M-6, precedence): for records a signer "held" read "records its declared history cites" (3.5). B-2. bp 5.2: "rejected" for "refused"; add "outcome".
