# taskchain Python second reader (stages 1 and 2)

Independent Python 3 implementation of taskchain v1.0.0 written from
`docs/SPEC-v1.md`, standard library only (no third-party packages, no network,
no Go sources inspected).

## Covers (stage 1)

- TC1 schema-free value layer: kinds 0-8, minimal LEB128 lengths, uint
  big-endian/minimal, text, digest/key, enum, lists/sets, structs, depth 8
  with implicit depth-1 root, diagnostics F05-F13, re-encode equality.
- TC1 record framing (`TC1`, header length, header, 64-byte signature, body
  length, body, no trailing bytes; header 1..8192, body <= 1 MiB, 0 withheld)
  and diagnostics F01-F04, F15, F16.
- Header and body schemas of SPEC 3.3 and A1, including header semantic rules.
- Digests `D(dom, x) = SHA-256(dom, 0x00, x)`, signing input
  `taskchain/v1/rec/<type>\0<header>`, record/body/terms/offer-terms/material
  digests, domain separation.
- Pure-Python strict Ed25519 (RFC 8032) verification, including rejection of
  small-order public keys, non-canonical encodings and S >= L.
- CLI: `python3 -m tc_reader vectors testdata/vectors` (run from `readers/py`;
  the directory argument is resolved to `../../testdata/vectors` when absent
  from the current directory). Exits non-zero on the first differing vector.

## Covers (stage 2)

- Bundle loading (records/, F15 name-vs-digest, ignored/not-record and
  ignored/trust-only listing), trust loading (issuers.json, policies.json,
  placements.json, assertions/, grants/, rosters/; canonical JSON and F18),
  and peer report loading (-c, canonical JSON and F19).
- The checker: per-type record validity and declared history, owner
  derivation, local/compare/final derivation, precedence and fork candidates,
  M-1 to M-8 (no-roster and org-roster branches), supported marks (A6),
  roster entries (A1-A5), availability/withheld bodies, single-use grants and
  single refusals, M-7 per acceptance, item alignment, pending parties and
  states.
- Canonical JSON report (3.8/6.2), `--max-level` redaction, suppressed and
  `--diagnose` reports, `RULE/slug` reasons, and exit codes 0-5.
- CLI:
  `python3 -m tc_reader check BUNDLE [-t TRUST] [-c REPORT]...
  [--exchanged] [--item ID] [--relied D] [--max-level L] [--diagnose]`.

## Does not yet cover (stage 3+)

- Signing/key generation, binding/grant construction, pack/unpack, merge CLI,
  fixture building, fuzzing.

## Vector status

76 of 76 vectors pass. (The stage-1 caveat about `struct-claim.json` no
longer reproduces against the frozen vectors; see `NOTES.md`.)

## Fixture status

All 41 frozen expected reports under `testdata/fixtures/*/expected/` are
reproduced byte-for-byte, with matching exit codes, using the arguments in the
fixture READMEs: f001 (12 reports), f002 (1), f003 (1), f004 (1), f005 (2),
f006 (9), f007 (3), f008 (3), f009 (9).
