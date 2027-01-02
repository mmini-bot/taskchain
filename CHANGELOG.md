# Changelog

## v1.0.1 - semantics settled, format unchanged

- Added [`docs/DESIGN-ADDENDUM-v1.1.md`](docs/DESIGN-ADDENDUM-v1.1.md): settles
  the six must-fix items of the round-64b spec review (semantic validity and
  branch derivation; grant standing and coverage; roster evidence ambiguities;
  report and comparison semantics; reason, diagnostic and exit classifications;
  byte-level rules). Where the addendum chooses a reading the Go code does not
  implement, or the code and text disagree, the item is marked DECISION with
  its consequence; two items are left to the owner under "Open (owner)"
  (alignment pending set; origin floor and claim threshold predicates).
- Folded every addendum rule into [`docs/SPEC-v1.md`](docs/SPEC-v1.md) as new
  sections A9 to A14 plus in-place clarifications, and added Appendix A
  [`docs/SPEC-v1-codes.txt`](docs/SPEC-v1-codes.txt): the exhaustive list of
  330 reason codes (`testdata/codes.txt` plus the six `ignored/*` and
  `merge/*` codes and four dynamically emitted grade codes that `codes.txt`
  omits).
- Corrected the domain-separation sentence in `docs/DESIGN.md` 3.6 (the type
  name is in the record and body domains only).
- Corrected after a second review: A9.4 now defines maximal tips as counting
  acceptances absent from every other counting acceptance's declared history,
  and the diagnostic rules assign leading-zero uints to F10 only and state one
  phase precedence rule matching `internal/canon` and `internal/record`.
- Corrected after cage confirmation (round 68): the grade-evidence clauses of
  A5 and A11.5 (and addendum 3.5) now agree and state what
  `roster.go gradeEvidence` does: the verified binding is a G1 fallback, not
  combined with entry or assertion grades, so a binding alone against a need
  above G1 yields unknown `M-8/grade-evidence-missing`, never fail; entry and
  assertion still combine to the lowest verified grade. No Go code, vector,
  fixture or expected report changed.
- No Go code, vector, fixture, expected report or Python reader changed; the
  format stays 1.0.0. `go test ./...` passes and the Python reader passes all
  76 vectors.

## v1.0.0 - frozen specification and M4 hardening

- Frozen normative specification at [`docs/SPEC-v1.md`](docs/SPEC-v1.md), merging
  DESIGN v4 with the M3 roster-evidence addendum. `docs/DESIGN.md` and
  `docs/DESIGN-M3.md` are kept as historical documents.
- Errata in A7: fixture f001's terms floors are 2, 2, 3 (G2, G2, G3), not all
  G3; its entries' grade 3 satisfies them. No record or expected report changed.
- Native Go 1.22 fuzz targets for the parsing surfaces (canonical value decoder,
  canonical JSON, record Parse/Verify, trust loading, bundle loading, peer report
  parsing, draft parsing), with checked-in seed corpora that ordinary
  `go test ./...` runs as regression. Long fuzz campaigns are optional; see
  [`docs/FUZZING.md`](docs/FUZZING.md).
- Passphrase-encrypted key files (`taskchain-ed25519-seed-v2`): PBKDF2-HMAC-SHA256
  with a per-file 16-byte salt and versioned iteration count, AES-256-GCM over
  the 32-byte seed with the header as associated data. `keygen -passphrase-file`
  writes them; `sign`, `bind`, `grant`, `withdraw` and `before` accept them
  transparently. Version-1 plaintext seed files stay readable.
- Rules unchanged; the independent second reader is not part of this release.
