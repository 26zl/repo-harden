# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
No release has been tagged yet, so everything below is unreleased.

## [Unreleased]

### Added

- `.editorconfig` matching the repository's existing formatting (tabs in Go
  and `go.mod`, two-space indentation elsewhere, LF line endings).
- This changelog.

### Changed

- Require Go 1.26.11 (`go.mod`, README) to pick up the standard-library fixes
  for GO-2026-6809 (`crypto/x509`), GO-2026-6617 and GO-2026-6859 (`net/http`)
  reported by govulncheck in CI.
- Align the tool versions listed in CONTRIBUTING.md with CI (govulncheck
  v1.7.0, GoReleaser 2.17.1).

### Fixed

- `THIRD_PARTY_LICENSES.txt` lists the runtime module versions that are
  actually built (`github.com/cli/go-gh/v2 v2.17.0`, `golang.org/x/sync
  v0.24.0`) and the Go 1.26.11 standard library, so the CI license policy
  check passes again.
- `harden`, `revert`, and `codify` compare the managed `branch-protection`
  ruleset by the settings repo-harden writes instead of GitHub's raw JSON. An
  empty `bypass_actors` list, the three merge methods GitHub lists for an
  unrestricted pull-request rule, and a new `updated_at` no longer make a
  successful harden end as `unknown`, a successful revert fail verification,
  or `codify` refuse a ruleset that `harden` created.
- `harden` and `revert` accept GitHub's `202 Accepted` answer to a CodeQL
  default-setup update and verify the result, instead of counting the
  repository as failed after the change was applied.

[Unreleased]: https://github.com/26zl/repo-harden/commits/main
