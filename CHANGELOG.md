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

- **Behaviour change:** `harden` now shows how many settings it will change in how many
  repositories and asks before writing. `--yes` (`-y`) skips the prompt, and without a terminal
  on stdin (or with `--token-stdin`) `harden` refuses to run unless `--yes` is given. Only the
  settings shown before the question are changed. `--dry-run` is unchanged.
- Require Go 1.26.11 (`go.mod`, README) to pick up the standard-library fixes
  for GO-2026-6809 (`crypto/x509`), GO-2026-6617 and GO-2026-6859 (`net/http`)
  reported by govulncheck in CI.
- Align the tool versions listed in CONTRIBUTING.md with CI (govulncheck
  v1.7.0, GoReleaser 2.17.1).

### Fixed

- Workflow token-permission audit no longer reports `repository-projects` and
  `artifact-metadata` as invalid scopes, and the release-tag ruleset check accepts
  `refs/tags/*` and `refs/tags/**` as covering all tags.
- GitLab `branch-protection-full` lists the protected-branch rules and matches the default branch
  against exact names and `*` wildcards, instead of reading a 404 for the branch name as "not
  protected". When several rules match, the most permissive one controls the branch, as GitLab
  documents. Gitea and Forgejo report `skipped` when matching rules disagree.
- A workflow, `.gitlab-ci.yml` or `bitbucket-pipelines.yml` whose YAML anchors
  refer to themselves, or expand exponentially, no longer crashes the whole
  audit with a stack overflow or exhausts memory; each node is visited once.
- `audit --format markdown` escapes Markdown and HTML in every cell, so a
  workflow file name or API-supplied text cannot inject disguised links, images
  or tags into a report posted to GitHub. The table output also strips control
  sequences from the repository and control columns.
- `secret-scanning` reports `skipped` instead of a critical `gap` for a
  repository whose security settings GitHub hides from tokens without admin
  access, and `harden` no longer tries to change it.
- `workflow-injection` also flags `github.event.pages`,
  `github.event.workflow_run.pull_requests` and
  `github.event.pull_request.head.repo.default_branch`.
- CI no longer fails on the Go 1.26.11 standard library advisories
  (GO-2026-7049, -7051, -7052) and on staticcheck 0.7.0 reading Go 1.27 export
  data: `go.mod` requires Go 1.27.5, `go-gh` is 2.17.1 and staticcheck is
  v0.8.2. This replaces the failing Dependabot update for `go-gh`.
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
