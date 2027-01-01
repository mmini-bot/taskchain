# taskchain

Signed handover records for a piece of work, and an offline checker: who accepted
the work, who holds it now, and which checks pass, fail or cannot be determined
from the records a reader holds.

Taskchain is a small, self-contained project. It does not deliver messages, store
records durably, form rosters, judge disputes, or decide dangerous operations.
It defines a canonical record format (TC1), the rules for signing and citing
records, and a checker that reads a bundle of records plus local trust evidence
and reports the derived position (assignee, owner) with per-check verdicts.

The design is in [`docs/DESIGN.md`](docs/DESIGN.md).

## Status

Milestone M1 (offline checking) is implemented: canonical encoding, records,
bindings, own-source standing grants, bundle and merge, the checker (M-1 to M-8,
with roster branches unknown), the CLI, test vectors and fixtures f001-f006.

Records come only from fixtures; production signing, the full grant lifecycle
and `before acting` are M2, roster evidence is M3.

## Build and test

Go 1.22 or newer; the build is pure Go with no external modules.

```sh
go build ./...
go test ./...
go run ./cmd/taskchain vectors
```

## Command line (M1)

```sh
taskchain digest [-d DOMAIN] FILE...
taskchain show FILE
taskchain verify FILE...
taskchain check BUNDLE [-t TRUST] [-c REPORT]... [--exchanged] [--item ID] [--relied D] [--max-level L] [--diagnose]
taskchain merge -o OUT BUNDLE...
taskchain vectors [DIR]
taskchain build FIXTURE [OUT]
```

Exit codes: 0 clean; 1 pending or unavailable; 2 rejected or invalid; 3 mismatch;
4 format error (report suppressed, or diagnostic with `--diagnose`); 5 usage or
I/O error.

## Licence

Apache-2.0 (see `LICENSE`).
