# Taskchain draft format and M2 tooling

This document describes the JSON drafts accepted by the M2 CLI commands
(`bind`, `sign`, `grant`, `withdraw`, `pack`, `unpack`) and the key file
created by `keygen`. Drafts follow DESIGN.md 3.3 field names and optionality
in lowercase, encoded as canonical JSON per DESIGN.md 3.8.

## Canonical JSON and value encoding

A draft is canonical JSON: UTF-8, object keys sorted bytewise and unique, no
whitespace, integers only (no null or booleans), lowercase hex, final LF.
Canonical JSON is validated before any field is read.

| Schema kind | JSON value |
|---|---|
| text | string |
| uint, enum | integer |
| bytes | lowercase hex string, even length (may be empty) |
| digest, key | 64 lowercase hex digits |
| struct | object |
| list, set | array |

Sets may be given in any order; the encoder sorts them and rejects duplicates
as F12. Ordered lists (terms stages, binding facts, points) keep the draft's
order.

Omitted keys mean the optional field is absent. An empty array is a present
empty list/set. There is no `null`. Header field `type` is the type name
string: `origin`, `offer`, `acceptance`, `refusal`, `release-request`,
`release`, `completion`, `report`, `closure`, `binding`, `grant`,
`withdrawal`, `assertion`, `roster` (type 20, trust evidence only). Declaration fields `E-1`..`E-5` are written
`e-1`..`e-5`. Optional salts are omitted to let the tool generate 16 bytes
from `crypto/rand`; supplying them reproduces fixtures (8.1).

## Full record draft (`sign`, `grant`, `withdraw`)

Top-level keys are the header fields; `body` holds the body fields.

### Common header fields

| Field | Kind | Notes |
|---|---|---|
| `v` | uint | optional, defaults to 1; any other value is rejected |
| `type` | string | required |
| `item` | text | required, except defaults to `-` for binding/assertion |
| `terms` | digest | required, except defaults to zero for binding/assertion |
| `signer` | key | optional, defaults to the signing key; if given must match it |
| `binding` | digest | required for non-binding types; zero/omitted for binding |
| `prev` | array of digest | optional, defaults to empty (empty is only valid for origin and standing types) |
| `roster` | object | optional, defaults to `{"kind":0}` |
| `hlevel` | enum 1..3 | required |
| `blevel` | enum 0..3 | required |
| `body` | object | required |

Roster object: `kind` 0, 1 or 2. Kind 0 allows no other fields. Kind 1
requires `issuer`, `id`, `version`, `digest`, `entry`. Kind 2 requires `id`,
`version`, `digest`, `entry` and forbids `issuer`.

### Header fields by type

- origin: `policies` (array of policy).
- offer: `kind` (1 handover, 2 return), `basis`, `prior`, `receiver`;
  `point` optional (required on return).
- acceptance, refusal, release-request: `offer`.
- release: `offer`; `request` optional.
- completion: `basis`.
- report: `point`, `basis`.
- closure: `outcome` (1..3), `basis`.
- binding: `party`; `node` optional.
- grant: `grantee`, `count` (1..3), `source`, `revocation` (1),
  `lifetime` `{kind, clock?, point?}`.
- withdrawal: `grant`.
- assertion: `subject`, `principal`, `kind` (1..2); `node` optional.

### Body fields by type

Every body has optional `salt` (16 bytes hex).

- origin: `terms` (required). Terms: `identifier`, `salt?`, `outcome`,
  `stages` (non-empty array of `{role, conditions, floor}` where a condition
  is `{name, need, value}`), `owner` `{kind, key?}`, `same-authority?`,
  `change-permission`, `grade`, `points?` (array of `{name, return}`),
  `reassignment`, `dangerous` `{categories, decider?}`, `policies`,
  `envelope?` `{declarations, limits}`, `refusal-allowance`, `overlap?`,
  `dispute`. Declarations: `e-1`..`e-5`. Limits: `effort`
  `{amount, unit, includes-checking}`, `time` `{kind, clock?, value}`,
  `disclosure` (array of `{material, level, keys}`; keys must be empty in a
  terms envelope), `loss`.
- offer: `stage`, `role`, `offer-terms?`, `grants`, `window?`
  `{clock, point}`. Offer-terms: `salt?`, `task`, `outcome`, `role`,
  `points?`, `declarations`, `limits` (disclosure `keys` allowed), `exposed`
  (array of `{data, level}`), `end`, `dispute`, `retention`, `overlap?`.
- acceptance: `role`, `conditions` (array of
  `{name, value, mark, evidence?}`), `permission` `{source, grants}`,
  `claim?` `{role, conditions, kind, origin?, controllers?}`,
  `offer-terms?`, `checking?`, `synthesis?`.
- refusal, release-request, release, withdrawal: `reason?`.
- completion: `result`, `criteria`.
- report: `text?`, `refs?`.
- closure: `note?`.
- binding: `facts` (exactly 6 entries, each `{value?, mark, evidence?}`:
  continuity, principal, instance, origin, human kind, permission).
- grant: `scope` `{item, terms, acts, data}` where an act is
  `{act, role?, level?}`; `target?`
  `{item, terms, stage, act, key}`.
- assertion: `freshness?` `{clock, until}`.
- roster: `grade` (0..4), `anchored?` (1, only with grade 2), `roles`
  (array of `{role, level, conditions}` where a condition is
  `{name, need, value}`: need 1 declared, 2 verified), `source` (digest;
  zero is the issuer's own org authority), `freshness?` `{clock, until}`,
  `effective?` `{clock, point}`. A roster record needs `item` "-" and zero
  `terms`, header 8 kind 1 with issuer equal to the signer, and a nonzero
  binding. One role per role name and one condition per condition name.

## Binding facts draft (`bind`)

`bind` takes the header from flags: `--party` is header `party`, optional
`--node` is `node`, `-r ROSTER` is a canonical JSON roster object either as a
file path or an inline object, and `-v V` sets its `version` (requires a
roster kind 1 or 2). The draft itself is:

```json
{"blevel":1,"facts":[...6 facts...],"hlevel":1,"salt":"<optional 32 hex>"}
```

`hlevel` and `blevel` are optional and default to 1. The signed record is
written to stdout.

## Commands and exit codes

- `keygen [-o FILE] [-passphrase-file FILE]`: fresh Ed25519 key from
  `crypto/rand`. With `-o`, writes the 4.3 seed file with mode 0600 and prints
  the public key hex; without `-o`, writes the seed file content to stdout.
  With `-passphrase-file FILE` (or `TASKCHAIN_PASSPHRASE_FILE`), `-o` is
  required and the file is written in the passphrase-encrypted version-2 format
  (SPEC-v1.md 4.3); `sign`, `bind`, `grant`, `withdraw` and `before` accept
  `-passphrase-file FILE` and read either seed file version.
- `bind ... --draft FILE`: writes the signed binding record (TC1 bytes) to
  stdout.
- `sign -k KEYFILE --draft FILE [-o OUT]`: writes the signed record to OUT or
  stdout.
- `grant` / `withdraw -k KEYFILE --draft FILE`: like `sign`, require the
  draft's `type` to match, write to stdout.
- `pack -o FILE BUNDLE...`: union of bundle record sets into a TCB1 container
  (`TCB1`, minimal LEB128 count, then each record length-prefixed with minimal
  LEB128, records sorted by digest ascending). Duplicate digests are F12.
- `unpack FILE DIR`: writes `DIR/records/<digest>.tcr` for every container
  record; rejects bad magic (F01), overruns (F03), trailing bytes (F04),
  unsorted records (F08) and duplicates (F12).

Draft validation failures are format diagnostics (exit 4): F05 unknown field,
F06 missing required field, F09 wrong JSON kind, F11 range/hex error, F12
duplicate set element, F18 non-canonical JSON. I/O and usage errors exit 5.

## `before acting` (M2)

`taskchain before BUNDLE [-t TRUST] -k KEYFILE [--item ID] [--stage N]
[--role ROLE] [--act accept-role|read-data] [--data D]... [--level L]
[--category NAME] [--policy D] [--human-only] [--at D]
[--outside-envelope FILE]` answers the three questions of DESIGN.md 6.8. The
caller key from `-k` identifies the actor and signs the optional report record.
Output is one canonical JSON object with keys `v`, `decision` (`allow`, `block`,
`refuse`, `mismatch`), `reason`, `caller`, `item`, `stage`, `role`, `act`,
`settled_assignee`, `role_holder`, `permission`, `permission_reason`,
`category`, `category_reason`, `stop` (`none`, `dangerous`, `human-only`) and
`report` (digest of an emitted outside-envelope report). Exit codes follow
DESIGN.md 7.4: 0 allow, 1 block (unknown), 2 refuse (denied or below-G3
dangerous/human-only stop), 3 mismatch, 4 format error, 5 usage/I/O. With
`--outside-envelope FILE` a below-G3 dangerous or human-only stop writes the
signed report record (point `outside-envelope`) to FILE.
