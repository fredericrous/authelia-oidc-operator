---
canonical: decisions:docs/plans/2026-12-13-ci-runs-uncovered-test-steps.md
phases: [1]
ticket: decisions:follow-ups/f184-ci-skips-different-command-steps
canonical-plan-id: p-01M9Q0JGSKQCJ2V4N5BFG3YEV7
status: done
---
Part of [CI runs uncovered test steps](https://github.com/fredericrous/decisions/blob/main/docs/plans/2026-12-13-ci-runs-uncovered-test-steps.md).

This repository's phase drops the `if: ${{ !contains(fromJSON(steps.attest.outputs.gates), '<gate>') }}`
lines greengate's tree-parity check flags: those steps run another command
than the laptop gate, so no attestation covers them.

## Code review

- authelia-oidc-operator: backend, platform (CI workflow `if:` lines, no code)

## Verification

Observed 2026-12-13 in the worktree, before the push:

- `greengate run tree-parity --all-files`: 4 `!` lines on origin/main (main.yml:68, pr.yml:127, :138, release.yml:58) → 0 after.
- `git diff origin/main -- .github/workflows`: 4 deletions, 0 additions, all `if: ${{ !contains(…, 'pre-push-go-test') }}`.
- `make test-unit`: exit 0. `go test ./... -coverprofile=coverage.out -covermode=atomic -race` with envtest assets: exit 0, every package ok. `make test-integration`: exit 0, Ginkgo "Ran 4 of 4 Specs", 0 skipped.
- `git status --short` after the local runs: empty (no generator or formatter change).
- Baseline: last PR Validation run 402 s (its unit-test step ran, 145 s), Main Branch 267 s (Run tests 57 s), Release 253 s (Run tests 85 s). Jobs set no `timeout-minutes`, so GitHub's 360-minute default bounds them.

## Implementation review

- implementation-review (opus): approve-with-changes; phase and Verification recorded here and in the canonical plan; the stale attestation comment is deliberate: the step's cleanup is a Non-goal (63k, 30 s).
- backend (sonnet): approve-with-changes; `make test || true`, the dead release `KUBEBUILDER_ASSETS` and the missing `timeout-minutes` are deliberate: they predate this change, filed as a follow-up (43k, 23 s).
- platform (sonnet): approve-with-changes; same three, deliberate for the same reason (41k, 23 s).
