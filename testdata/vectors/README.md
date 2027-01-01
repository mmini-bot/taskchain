# Taskchain test vectors

All files are canonical JSON (DESIGN.md 3.8) checked by `taskchain vectors`.
The byte-exact design vectors V-1, V-2, V-D8 and V-D9 (DESIGN.md 3.9) are
frozen; the remaining files provide one vector per record type, body, struct
and format code.

## Format-code coverage (DESIGN.md 3.10)

| Code | Meaning | Vector(s) |
|------|---------|-----------|
| F01 | magic | `negative-F01.json` |
| F02 | header length | `negative-F02.json` |
| F03 | signature or body length, overrun | `negative-F03.json` |
| F04 | trailing bytes | `negative-F04.json` |
| F05 | unknown tag | `negative-F05.json` |
| F06 | missing tag | `negative-F06.json` |
| F07 | repeated tag | `negative-F07.json` |
| F08 | misordered tag | `negative-F08.json` |
| F09 | wrong kind | `negative-F09.json` |
| F10 | non-minimal length (all LEB128 lengths) | `negative-F10.json` |
| F11 | out of range / invalid field value | `negative-F11.json` |
| F12 | set disorder or duplicate | `negative-F12.json` |
| F13 | depth | `negative-F13.json`, `V-D9.json` |
| F14 | invalid signature | `negative-F14.json` |
| F15 | file name not the digest | `negative-F15.json` |
| F16 | body not matching header 11 | `negative-F16.json` |
| F17 | history cycle | **omitted**: a history cycle requires a SHA-256 collision, so no finite vector can exhibit one; the rule is checked structurally and needs no test vector |
| F18 | malformed trust input | `negative-F18.json` |
| F19 | malformed comparison report | `negative-F19.json` |

## Per-type and struct vectors

- Records and bodies: `record-<type>.json`, `body-<type>.json` for origin,
  offer, acceptance, refusal, release-request, release, completion, report,
  closure, binding, grant, withdrawal, assertion and roster (type 20).
- Structs: `struct-<name>.json` covering declarations, stages/conditions,
  terms, envelope, limits, disclosure, offer-terms (including exposed field
  8 in `struct-exposed.json`), policies, points, effort/time, owner,
  dangerous, claims, permissions, scope, target, grant acts, lifetime,
  freshness, roster, facts, window. `body-roster.json` and
  `record-roster.json` cover the type 20 roster extract record.
- Frozen design vectors: `V-1.json`, `V-2.json`, `V-D8.json`, `V-D9.json`.
