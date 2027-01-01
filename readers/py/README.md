# taskchain Python second reader (stage 1)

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

## Does not yet cover (stage 2+)

- The offline checker: items, positions, M-1 to M-8, trust evidence
  (except minimal F18/F19 shape checks used by the negative vectors), bundles,
  merge, grants/standing, reports and exit codes.
- Signing/key generation, binding/grant construction, pack/unpack, fixtures.

## Vector status

75 of 76 vectors pass. `struct-claim.json` cannot be reproduced from the
specification as written: SPEC 3.3 says acceptance `claim` field 2 conditions
are "as 3" (acceptance condition `{name t, value b, mark e, evidence d O}`),
which `body-acceptance.json` follows, while `struct-claim.json` encodes the
terms stage condition `{name t, need e, value b}`. See `NOTES.md`.
