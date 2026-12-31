---
status: active
branch: prog/follow-ups/f444-authelia-oidc-operator-should-reconcile-flake
ticket: decisions:follow-ups/f444-authelia-oidc-operator-should-reconcile-flake
repos: [authelia-oidc-operator]
phases: [1]
plan-id: p-01MB5EYW12MTVY89DRFG27VWJY
---
# "Should reconcile on updates" no longer races the controller's status write

## Review panel

📍 authelia-oidc-operator · 669 words · next: land the plan, then the spec change. Panel: backend.
👉 **Decide:** none — approve if a stale-copy Update is the flake (probe shows the 409).
**Changed by review:** baseline and uncached `-race` load runs; a negative check on the ConfigMap wait; Cause no longer names a requeue.
**Verdicts:** 1 approve; 0 carried; round 1: backend, lang:go, platform, tui, unix approve-with-changes; 1 remove accepted (backend#4); words 447 → 669 (×1.50, past ×1.25: decided-by: agent (ADR-0080), the additions are verification fixes); codex: not run.

## Picture

```
 spec: Get (rv1, Ready) ---------------------------- Update(rv1) -> 409
 controller:            reconcile #2: Status().Update -> rv2
 fix:   RetryOnConflict { Get (rv2); append URI; Update(rv2) } -> ok
        then wait for the URI in authelia-config (the reconcile)
```

The spec's stale copy loses to a status write that lands between its read
and its write; the fix re-reads on conflict, then checks the reconcile.

## Goal

The Ginkgo spec "Should reconcile on updates" (OIDCClient Controller
Integration) passes on repeated `make test` runs under load, and its fix
names the cause.

## Cause

The spec reads the client once it is Ready, appends a redirect URI to that
copy and calls a bare `k8sClient.Update`. The controller writes the same
object's status (`Ready`, `LastSyncedAt`) on every reconcile, and a second
reconcile of the client can land between the spec's Get and its Update.
The likely trigger is the Secret watch: it enqueues the clients that
reference a Secret, and the spec creates the Secret just before the client,
so a late-handled Secret event reconciles the client a second time. The
controller's own requeues come 30 s after a failure, past the wait. No
failing run's log was kept, so the trigger is inferred from the code, and
the 409 itself is shown by the probe (Verification 1). When that write
falls in a later second than the first, the resourceVersion moves and the stale Update fails with 409 "the object has
been modified". Under load the window between the Get and the Update, and
the chance of a second reconcile, both grow. It is a race in the spec, not
in the controller: the controller already re-reads and retries its own
status write (`updateClientStatus`, `retry.RetryOnConflict`).

The 10 s wait is not the cause: under load average 54 the first reconcile
took about 1.3 s.



## Phases

### Phase 1: the spec

1. `controllers/oidcclient_controller_test.go`: the update re-reads the
   client and retries on conflict (`retry.RetryOnConflict`), as the
   controller does.
2. Same spec: after the spec change is read back, assert that the
   controller reconciled it, by waiting for the new redirect URI in the
   `authelia-config` ConfigMap. The spec's name claims a reconcile; it
   checked only the API server's echo before. That one wait gets 40 s, past
   the controller's 30 s requeue after a failed ConfigMap write, and uses
   `Eventually(func(g Gomega) {...})` with the `Get` error asserted, so a
   failure names it instead of showing an empty string.

## Non-goals

No change to the controller, the shared timeouts, the Makefile or the
workflows.

## Verification

1. input: a throwaway probe spec (not committed) that, once the client is
   Ready, writes its status with a `LastSyncedAt` one hour ahead and then
   does the old bare Update of the stale copy → expected: 409 Conflict; then
   the new re-read and retry form, with another distinct status write
   between its Get and its Update on the first attempt only → expected:
   succeeds on the second attempt.
2. input: the compiled controllers suite (`go test -c -race`, run with
   `-test.count=1`, so no cached result) with `KUBEBUILDER_ASSETS` from
   `make envtest-assets`, 20 times, with 16 CPU burners on a 12-core host,
   first on the old spec, then on the new one → expected: the old failure
   count is recorded (a first run without `-race` failed 0 of 20 at load
   average 54 to 158; when the load does not reproduce the flake,
   Verification 1 carries the proof); the new spec passes 20 of 20 (`pass=20 fail=0`, and the loop
   exits 0: it ends with `[ "$fail" -eq 0 ]`).
3. input: `make test` in the worktree → expected: exit 0.
4. input: the new spec with the Update unchanged, but the ConfigMap assertion
   looking for a URI that is never appended (not committed) → expected: the
   earlier steps pass and the ConfigMap wait fails after 40 s.

## Code review

- authelia-oidc-operator: lang:go (backend, unix and tui left out: one test file, no product or command-line change)

## Full reviews (reference)

- Round 1, plan-review-backend (sonnet): approve-with-changes, 36k, 31 s. 1 high: no baseline, test cache; 2 medium: "a requeue" unsupported; 3 medium: no check that the ConfigMap wait can fail; 4 low remove: release-step sentence. All accepted.
- Round 1, plan-review-language go (sonnet): approve-with-changes, 29k, 54 s. 1 medium: ConfigMap wait below the 30 s requeue (40 s); 2 medium: `-count=1`, baseline, `-race`; 3 medium: probe never drove the retry path. All accepted.
- Round 1, plan-review-platform (sonnet): approve-with-changes, 30k, 22 s. 1 high: test cache. Accepted, merged into Verification 2.
- Round 1, plan-review-tui (sonnet): approve-with-changes, 14k, 17 s. 1 medium: test cache; 2 low: `Eventually(func(g Gomega))` names the Get error. Both accepted.
- Round 1, plan-review-unix (sonnet): approve-with-changes, 13k, 14 s. 1 low: the loop exits 0 on failures. Accepted.
- Round 2, plan-review-backend (sonnet): approve-with-changes, 18k, 14 s. 1 high: Verification 4 failed at the wrong step. Accepted.
- Re-run, plan-review-backend (sonnet): approve, 19k, 5 s, on the final body.
- codex: not run (a ticket session in a drive).

<!-- panel: repos=authelia-oidc-operator adds= reviewers=backend,lang:go,platform,tui,unix body-sha=d5c1a63b3884 -->
