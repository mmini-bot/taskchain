# Fuzzing

Go 1.22 native fuzzing (standard library only; no third-party modules) covers
the parsing surfaces. Each target has a checked-in seed corpus under the
package's `testdata/fuzz/<Target>/` directory, so ordinary `go test ./...` runs
every seed as a regression test. Fuzz campaigns are not part of the main CI job.

## Targets

| Target | Package | Surface |
|---|---|---|
| `FuzzCanonDecode` | `internal/canon` | schema-free TC1 value decoder |
| `FuzzCanonJSON` | `internal/canon` | canonical JSON parser |
| `FuzzRecordParse` | `internal/record` | record `Parse` / `ParseUnverified` / `Verify` |
| `FuzzTrustLoad` | `internal/trust` | trust directory (JSON files and trust records) |
| `FuzzBundleLoad` | `internal/bundle` | bundle directory loader |
| `FuzzPeerReport` | `internal/check` | comparison report parsing (`check -c`) |
| `FuzzDraftParseRecord` | `internal/draft` | full record draft parsing |
| `FuzzDraftParseFacts` | `internal/draft` | binding facts draft parsing |
| `FuzzDraftParseRosterJSON` | `internal/draft` | roster header descriptor JSON |

Properties checked on every input: no panic and no allocation blow-up (inputs
are size-capped and the formats bound depth, list sizes and lengths); every
accepted input re-encodes to the same bytes (canonical re-encode equality);
every rejected input returns a diagnostic code, not a crash.

## Running locally

```sh
go test ./...                                                      # runs all seed corpora as regression
go test -run=^$ -fuzz=FuzzCanonDecode -fuzztime=60s ./internal/canon
go test -run=^$ -fuzz=FuzzCanonJSON -fuzztime=60s ./internal/canon
go test -run=^$ -fuzz=FuzzRecordParse -fuzztime=60s ./internal/record
go test -run=^$ -fuzz=FuzzTrustLoad -fuzztime=60s ./internal/trust
go test -run=^$ -fuzz=FuzzBundleLoad -fuzztime=60s ./internal/bundle
go test -run=^$ -fuzz=FuzzPeerReport -fuzztime=60s ./internal/check
go test -run=^$ -fuzz=FuzzDraftParseRecord -fuzztime=60s ./internal/draft
go test -run=^$ -fuzz=FuzzDraftParseFacts -fuzztime=60s ./internal/draft
go test -run=^$ -fuzz=FuzzDraftParseRosterJSON -fuzztime=60s ./internal/draft
```

Only one fuzz target can run per `go test -fuzz` invocation, so pass `-fuzz=^Name$`.
If fuzzing finds a failing input, Go writes it under the package's
`testdata/fuzz/<Target>/` directory; keep it as a regression seed once the bug
is fixed.

The optional `.github/workflows/fuzz.yml` job runs each target briefly on manual
`workflow_dispatch` only. It never runs on push or pull request.
