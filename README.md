# taskchain

Signed handover records for a piece of work, and an offline checker: who accepted
the work, who holds it now, and which checks pass, fail or cannot be determined
from the records a reader holds.

Taskchain is a small, self-contained project. It does not deliver messages, store
records durably, form rosters, judge disputes, or decide dangerous operations.
It defines a canonical record format, the rules for signing and citing records,
and a checker that reads a bundle of records plus local trust evidence and
reports the derived position (assignee, owner) with per-check verdicts.

Status: design in progress (DESIGN v1 in `docs/`). Nothing is implemented yet.

## Licence

Apache-2.0 (see `LICENSE`).
