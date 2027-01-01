# Notes: specification ambiguities and choices (stages 1 and 2)

Every place where `docs/SPEC-v1.md` was ambiguous or silent, and what this
reader chose. Line references are to the frozen specification text.

## Encoding / diagnostic layer

1. **F10 covers non-minimal uint as well as non-minimal LEB128 lengths.**
   SPEC 3.2 says uint has "no leading zero" and F10 is "non-minimal"; the
   vector README calls F10 "non-minimal length (all LEB128 lengths)".
   `negative-F10.json` changes header field 1 from `01 03 01 01` to
   `01 03 02 00 01` (uint 1 encoded as `00 01`) with offset 8, i.e. the first
   value byte, not a length byte. Chosen: leading-zero uint is F10 at the
   first value byte; non-minimal LEB128 length is F10 at the length's first
   byte.

2. **Tag range errors.** SPEC says field tags are 1..127 and 0 for list
   elements. Tag 0 in a struct, tag > 127, and a nonzero tag inside a list have
   no stated diagnostic; chosen F05 at the tag byte (unknown tag).

3. **Unknown kind.** Kind bytes above 8 are not covered; chosen F09 at the tag
   byte.

4. **Kind 0 absent rules.** Kind 0 must have length 0; absent is the only
   encoding of an omitted optional field. Kind 0 with nonzero length chosen
   F11 at the field tag. Required field encoded as kind 0 chosen F09.

5. **Truncated TLV field / value overrun.** Not explicitly assigned. Chosen:
   truncated field header or value extending past its container -> F11 at the
   field tag; truncated/malformed LEB128 length -> F10 at the length start.

6. **Depth counting and offset.** A bare value sequence (header, body, decoder
   vector) is depth 1; a struct or list field adds 1. For a list, the list
   adds one level and a struct/list element adds another. F13 offset is the
   tag byte of the field/element whose container would exceed depth 8
   (matches `V-D9` offset 21 and `negative-F13` offset 25).

7. **List element rules.** List elements must be tagged 0 and all have one
   kind; maximum 256 elements. Chosen: wrong element tag F05, element kind 0 or
   mixed kinds or wrong schema kind F09, over 256 elements F11 at the list
   field.

8. **Set ordering.** "ascending bytewise by element encoding" chosen to mean
   the complete encoded element bytes including the leading tag 0, kind,
   length and value. Disorder or equality is F12 at the later element's tag
   byte (`negative-F12` offset 165).

9. **Error offset conventions.** Derived from vectors: F09/F11 report the
   field tag byte (`F09` offset 5, `F11` offset 187 though the enum value byte
   is at 190); F05/F07/F08 report the offending tag byte; F06 reports the tag
   byte of the next found field where the missing field was expected (or end
   of struct if trailing fields are missing); F12 reports the offending
   element tag byte; F16 reports the body start (330) not the changed body
   byte; F14 reports signature start (265); F04 reports the first trailing
   byte.

10. **First error ordering.** The spec says stop at lowest offset then lowest
    code. This implementation stops at the first error found in its phase
    order (framing, header schema-free, header schema, signature, body digest,
    body schema); it does not globally merge errors discovered in different
    phases. No vector exercises a conflict between phases.

11. **Re-encode mismatch.** The code/offset to use when a decoder's canonical
    re-encoding differs is unstated; chosen F10 at the first differing byte.
    (All accepted vectors re-encode identically.)

12. **Framing lengths.** Header length LEB128 non-minimal chosen F10 at offset
    3; header length 0 or >8192 chosen F02 at offset 3 (vector F02); header
    length overrunning the file chosen F02 at offset 3; truncated signature
    chosen F03 at signature start (vector F03); body length non-minimal F10 at
    its length byte; truncated body length F03; body > 1 MiB F03 at its length
    byte; truncated body F03 at body start; bytes after body F04 at that
    offset. Withheld body (length 0) skips schema and F16 checks.

13. **F16 timing.** Body digest is checked against header 11 before decoding
    the body schema; offset is the body start per `negative-F16`.

## Schemas and header semantics

14. **Presence of optional fields.** "Every schema field appears once, in
    ascending order" read literally: optional omitted fields are present as
    `tag 0x00 0x00` (kind 0, length 0). All vectors confirm this. "O (absent)"
    on terms 15 overlap and offer-terms 12 overlap is read as must-be-absent
    kind 0; a non-absent value is rejected F11.

15. **Type-specific header constraints not fully stated.** Chosen to enforce:
    item matches `[A-Za-z0-9._:-]{1,64}`; item `"-"` only for binding (16),
    assertion (19), roster (20) and other types may not use `"-"`; terms digest
    zero for 16/19/20 and nonzero otherwise; binding digest zero only in a
    binding and nonzero otherwise; prev may be empty only for origin and
    standing records (1, 16-20); offer kind 2 (return) requires point;
    roster extract (type 20) requires roster kind 1, issuer equal to signer,
    and empty prev. Not enforced here (checker-level): receiver != prior,
    policy pins, point marked return, etc.

16. **Header roster struct presence.** Subfields 2..6 are always encoded
    (kind 0 when absent). Presence must match kind: 0 none present; 1 all
    present; 2 fields 3..6 present with 2 absent. Violation chosen F11 at the
    contradicting subfield tag.

17. **Enum ranges.** Ranges taken from the parenthetical text. Fields with a
    single listed value (`revocation` 1, acceptance `checking` 1, roster body
    `anchored` 1) are restricted to that value when present. Terms 10
    reassignment is restricted to 0. Roster body `anchored` = 1 requires
    grade 2. Header type accepts only defined v1 ids 1..9 and 16..20; reserved
    32..63 are not accepted (F11).

18. **Salt lengths.** Only body salt is explicitly written "16 bytes" in the
    schema lines; 3.4 says every body, terms and offer terms has a 16-byte
    salt. Chosen: all salt fields (`b`) are fixed 16 bytes, including offer,
    offer-terms and roster body salt.

19. **Binding facts list.** "facts L of 6 s" read as exactly 6 elements,
    order not sorted (L). A wrong count is F11.

20. **Terms 13 envelope.** "disclosure keys empty" enforced inside the terms
    envelope limits (keys list must be empty); other limits uses (offer-terms)
    allow nonempty keys.

21. **Claim conditions conflict with a vector.** SPEC 3.3 line 65 says
    acceptance `claim` field 2 is "conditions (as 3)", i.e. the acceptance
    condition struct `{1 name t, 2 value b, 3 mark e, 4 evidence d O}`.
    `body-acceptance.json` follows that. `struct-claim.json` instead encodes
    `{1 name t, 2 need e, 3 value b}` (the terms stage-condition struct) and
    fails schema decoding at offset 21 (F09). This reader is kept strict to the
    specification rather than accepting both.

22. **Roster uniqueness rule.** A1's "at most one role per role name / one
    condition per condition name; otherwise fails authentication
    (roster/duplicate-name)" is an authentication/checker rule, not a format
    F-code; not checked in stage 1.

23. **Body/header cross-checks.** For offers, body 4 offer-terms is required
    when header roster kind is 0 and absent for roster kinds 1 and 2; for
    acceptances, body 6/7 are required without a roster; for grants, target is
    required for count 1 or 2. Violations chosen F11 at the body field.

## Digests, signatures, vectors CLI

24. **Signatures and keys.** Strict RFC 8032: canonical A and R encodings,
    S < L, small-order public key rejected, cofactorless verification
    `[S]B = R + [h]A`. Small-order R is not rejected (spec says small-order
    keys). Signing input uses the raw header bytes; record digest is
    SHA-256(signing input).

25. **F15 filename.** Checked only as the basename `<64 lowercase hex>.tcr`
    against the recomputed record digest; directory path/prefix is left to
    the bundle loader. Mismatch is F15 offset 0.

26. **F18/F19 vectors.** Stage 1 does not implement trust evidence or report
    checking. For these two vectors the CLI performs a minimal canonical JSON
    check (3.8: sorted unique keys, no whitespace, integers only, lowercase
    escapes, final LF) plus top-level shape checks (trust object must be one of
    `issuers`/`pins`/`placements`; report object must have the nine top-level
    keys and v=1). Malformed input is reported as F18/F19 at offset 0.

27. **CLI path resolution.** The command line is documented as
    `python3 -m tc_reader vectors testdata/vectors`; when run from
    `readers/py` the literal `testdata/vectors` does not exist, so the runner
    falls back to `../../testdata/vectors`.


## Checker, trust evidence and reports (stage 2)

28. **Offer-terms field 5 `points` is optional.** SPEC 3.3 writes offer-terms
    `5 points (as terms 9)`, and terms 9 is `O`. The stage-1 schema had it
    required; it is now optional, which also fixes decoding of the offer
    fixtures. (All 76 vectors still pass; the stage-1 `struct-claim.json`
    caveat no longer reproduces against the frozen vectors.)

29. **Trust scope digest uses the path relative to the trust root.** SPEC 6.2
    says the scope trust digest is `D("taskchain/v1/trust", path, 0x00, bytes)`.
    The frozen reports require `path` to be the path under the trust directory
    without the `trust/` prefix (e.g. `policies.json`,
    `rosters/04be....tcr`), while the row's `"file"` field is
    `trust/<path>`. Record digest remains `D("taskchain/v1/report", bytes)`.

30. **Scope records and bodies include held trust `.tcr` records.** The frozen
    reports list the bundle records and the trust evidence `.tcr` records
    (assertions, roster entries, issuer bindings) together in `scope.records`
    and `scope.bodies`; JSON trust files are listed only in `scope.trust`.
    Items are still derived only from bundle item records (types 1-9).

31. **Single refusal versus absence of a positive grant.** SPEC 5.2 says a
    single refusal in the act's history bars its target "whatever standing
    grant exists", while f008 H-2 expects `M-5/no-positive-grant` when only a
    single refusal was cited (no positive grant exists) and H-1 expects
    `M-5/single-refusal` when a standing grant is present. Chosen order:
    evaluate positive grants first; if none, report `no-positive-grant`;
    otherwise a matching single refusal reports `single-refusal`.

32. **Mismatch branches and pending offers.** SPEC 6.4/6.3 says dependents on
    a Mismatch branch are judged as if its acceptance counted, marked
    "branch", settling nothing. The frozen reports distinguish two cases:
    a 6.4(c) competing-branch Mismatch (f006 merged, f007 Y) closes the offer
    (no pending receiver), while a reliance Mismatch (f009 6b, 6.4(a)) leaves
    the offer open with its receiver pending and state `offered`. Implemented:
    only fork-branch mismatch acceptances close offers; other Mismatches do
    not move or close.

33. **M-5 roster failure precedence.** A4 says "Any fail fails M-5, else any
    unknown, else pass." Implementation evaluates steps in order and prefers
    fail over unknown, reporting the first fail reason; stage B stale/
    contradicted reasons are reported as `roster/stale`,
    `roster/contradicted`, etc., whereas entry absence is
    `M-5/roster-entry-missing` as the frozen reports show.

34. **Format-error reports.** No fixture exercises exit 4; implemented as
    authority `suppressed` with empty items/comparisons/alignment (or
    `diagnostic` with derived items/comparisons for `--diagnose`), errors
    sorted by file, offset, code, and exit 4. Trust `.tcr` decode errors are
    mapped to F18; filename mismatches to F15.

35. **Origin floor reasons.** SPEC 2.2/A5 does not assign a distinct origin
    reason for grade-evidence failure in `codes.txt`; chosen mapping is
    `origin/binding-invalid` for a failing grade and `origin/binding-missing`
    for unknown evidence. No fixture exercises an origin floor failure.
