# RepoReady

RepoReady is an offline, read-only release-readiness auditor for software repositories. It catches the small packaging, workflow, documentation, and Git mistakes that make a project hard to install or trust.

## Install

Build from source with `go build ./cmd/repoready`. Release archives are documented in `dist/` when published.

## Usage

```sh
repoready check
repoready check --profile go
repoready check --profile rust --format json
repoready check --profile node --format sarif
repoready release-check --version 1.2.3 --format markdown
repoready verify-assets ./dist
repoready explain actions.reference
repoready init
repoready list-checks
```

Normal checks never execute repository scripts. `--allow-exec` only records that optional profile commands may be run in an isolated environment; it is intentionally not an automatic repair facility.

## Supported platforms

RepoReady supports Linux, macOS, and Windows where Go supports the host. Archive verification rejects unsafe paths and link entries before extraction, including on non-POSIX filesystems.

## Limitations

Checks are deterministic and offline. Findings marked **heuristic** require human review; GitHub Action tags are syntax-checked only and are not looked up remotely. Secret-like findings never print secret values.

## Outputs and exit status

Use `--format terminal|json|markdown|sarif`. Exit status is 0 when ready, 1 for unsuppressed blocking findings, and 2 for invalid configuration or an operational failure. See [the check catalogue](docs/checks.md) and [configuration reference](docs/configuration.md).

## ReplayForge profile

`repoready check --profile replayforge` demonstrates the ReplayForge v0.1.0 class of failures: invalid action references, installer repository mismatch, documentation of a nonexistent version flag (the CLI has a `version` subcommand), a missing `pilot.toml`, and portable archive safety. It makes no network calls.

## Development

```sh
go fmt ./...
go vet ./...
go test ./...
go test -race ./...
go build ./...
```

Read [custom check development](docs/custom-checks.md) before extending the catalogue.
