# taskchain

Signed handover records for a piece of work, and an offline checker: who accepted
the work, who holds it now, and which checks pass, fail or cannot be determined
from the records a reader holds.

Taskchain is a small, self-contained project. It does not deliver messages, store
records durably, form rosters, judge disputes, or decide dangerous operations.
It defines a canonical record format (TC1), rules for signing and citing records,
and a checker that reads a bundle of records plus local trust evidence and
reports the derived position (assignee, owner) with per-check verdicts.

The design is in [`docs/DESIGN.md`](docs/DESIGN.md); the M3 roster-evidence
addendum is in [`docs/DESIGN-M3.md`](docs/DESIGN-M3.md); the draft format and M2
tooling are in [`docs/DRAFTS.md`](docs/DRAFTS.md).

## Status

Milestone M3 is implemented: canonical encoding, records including the type 20
roster extract ("roster"), bindings, keys and production signing (`keygen`,
`bind`, `sign`, `grant`, `withdraw`), pack and unpack, the full grant lifecycle
(own and derived sources with narrowing and cascade, withdrawals in the act's
history / cited by it / held elsewhere, single-use allow consumption and
ordering, single refusals, reader-placed `until` lifetimes), trust rosters
(`rosters/`, entries verified per A3), the offline checker with the roster
branches of M-5 and M-8 (grade evidence, anchored G2, freshness and superseding
by placement, equivocation) and supported marks citing entries or assertions,
`before acting` with the `outside-envelope` report, test vectors, and fixtures
f001 (G3 handover Accepted) through f009 (roster negatives). A type 20 record
inside a bundle is ignored and listed as `ignored/trust-only`.

## Build and test

Go 1.22 or newer; the build is pure Go with no external modules.

```sh
go build ./...
go test ./...
go run ./cmd/taskchain vectors
```

## Command line (M2)

```sh
taskchain digest [-d DOMAIN] FILE...
taskchain show FILE
taskchain verify FILE...
taskchain check BUNDLE [-t TRUST] [-c REPORT]... [--exchanged] [--item ID] [--relied D] [--max-level L] [--diagnose]
taskchain before BUNDLE [-t TRUST] -k KEYFILE [--item ID] [--stage N] [--role ROLE] [--act ACT] [--data D]... [--level L] [--category NAME] [--policy D] [--human-only] [--at D] [--outside-envelope FILE]
taskchain merge -o OUT BUNDLE...
taskchain keygen [-o FILE]
taskchain bind -k KEYFILE --party P [--node N] [-r ROSTER] [-v V] --draft FILE
taskchain sign -k KEYFILE --draft FILE [-o OUT]
taskchain grant -k KEYFILE --draft FILE
taskchain withdraw -k KEYFILE --draft FILE
taskchain pack -o FILE BUNDLE...
taskchain unpack FILE DIR
taskchain vectors [DIR]
taskchain build FIXTURE [OUT]
```

### `before acting`

`before` answers the three questions of DESIGN.md 6.8 before caller KEYFILE
performs an act on an item:

1. `settled_assignee` / `role_holder`: is the caller the settled assignee, or
   does the caller hold the role through a standing positive grant?
2. `permission`: does the caller hold a positive grant covering the act, with
   evidence and standing established under 5.2 (own/derived source, withdrawals,
   single-use consumption, single refusals, placed lifetimes)?
3. `category`: is the act's category resolved by a cited policy (a terms policy
   matching a reader pin; unstated categories are unknown)?

Flags use the record/draft vocabulary:

- `--item ID` item to check (default: the bundle's only item);
- `--stage N` stage index (default 0);
- `--role ROLE` stage role (default: the role stated by the terms stage);
- `--act accept-role|read-data` act enum (also accepts `1`/`2`; default
  `accept-role`);
- `--data DIGEST` repeatable data digest for `read-data`;
- `--level L` data level 0..3 (default 1);
- `--category NAME` category being performed (omitted: unknown);
- `--policy DIGEST` cited policy digest (default: the sole terms policy);
- `--human-only` the act is human-only;
- `--at DIGEST` record digest defining the act's declared history position
  (optional; default no declared history);
- `--outside-envelope FILE` when below G3 a dangerous or human-only act stops,
  write the signed report record (report point `"outside-envelope"`, signed by
  the caller key) to FILE.

Output is one canonical JSON object (3.8) with keys always present:
`v` (1), `decision` (`allow`, `block`, `refuse` or `mismatch`), `reason`
(reason code or empty), `caller` (key hex), `item`, `stage`, `role`, `act`,
`settled_assignee`, `role_holder`, `permission`, `permission_reason`,
`category`, `category_reason`, `stop` (`none`, `dangerous` or `human-only`),
and `report` (digest of the emitted outside-envelope report, or empty).
Answers are `pass`, `fail` or `unknown`.

Exit codes follow DESIGN.md 7.4: 0 allow; 1 block (unknown required evidence,
standing, or category); 2 refuse (denied permission, not assignee/role holder,
or a below-G3 dangerous/human-only stop); 3 mismatch (conflicting branches such
as unordered single uses); 4 format error in an input; 5 usage or I/O error.

## Licence

Apache-2.0 (see `LICENSE`).
