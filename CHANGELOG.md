# Changelog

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
