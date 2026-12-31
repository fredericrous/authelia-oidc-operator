---
status: done
branch: prog/follow-ups/f444-authelia-oidc-operator-should-reconcile-flake
ticket: decisions:follow-ups/f444-authelia-oidc-operator-should-reconcile-flake
repos: [authelia-oidc-operator]
phases: [1]
plan-id: p-01MB5EYW12MTVY89DRFG27VWJY
---
# "Should reconcile on updates" no longer flakes under load

## Review panel

📍 authelia-oidc-operator · 806 words · next: land the plan, then the test-suite change. Panel: backend, lang:go.
👉 **Decide:** none — approve if fixing all three causes (short wait, `:8080` collision, stale-copy Update) is right; which one hit f278 is unknown.
**Changed by review:** baseline and uncached `-race` load runs with a companion suite; a negative check on the ConfigMap wait; three causes named.
**Verdicts:** delta after implementation: 2 approve-with-changes, all applied; round 1: backend, lang:go, platform, tui, unix approve-with-changes; round 2: backend approve; 1 remove accepted (backend#4); words 447 → 806 (×1.80: two causes found in implementation; decided-by: agent (ADR-0080)); codex: not run.

## Picture

```
 spec: Get (rv1, Ready) ---------------------------- Update(rv1) -> 409
 controller:            reconcile #2: Status().Update -> rv2
 fix:   RetryOnConflict { Get (rv2); append URI; Update(rv2) } -> ok
        then wait for the URI in authelia-config (the reconcile)
```

The drawing shows one of three causes: the spec's stale copy loses to a
status write. The other two are a 10 s wait shorter than a loaded reconcile
(now 60 s) and two suites colliding on `:8080` (listener now off).

## Goal

The Ginkgo spec "Should reconcile on updates" (OIDCClient Controller
Integration) passes on repeated `make test` runs under load, and its fix
names the causes found.

## Cause

Implementation found three ways for this spec to fail under load. None is a
race in the controller.

1. The wait is too short (the main cause). Each reconcile hashes every
   client secret with PBKDF2-SHA512 at 310,000 iterations
   (`pkg/assembler/assembler.go`, `hashSecretPBKDF2`), one after another.
   The specs share one control plane, so by the last spec, "Should
   reconcile on updates", three clients carry secrets and its reconcile is
   the slowest. Under 16 CPU burners, `-race` and a second suite, one
   reconcile took about 10 s, the spec's 10 s wait (log of an old-spec run,
   Verification 2).
2. The suite's manager binds the metrics server on `:8080`. Two suites on
   one host (a parallel `make test`, another worktree) collide: the second
   manager fails to start (`listen tcp :8080: bind: address already in
   use`), and the failure lands on whichever spec is running.
3. The spec updates a stale copy. It reads the client once it is Ready and
   calls a bare `k8sClient.Update` on that copy. The controller writes the
   same object's status (`Ready`, `LastSyncedAt`) on every reconcile. A
   second reconcile (likely a late-handled event from the Secret watch,
   since the spec creates the Secret just before the client) whose write
   falls in a later second moves the resourceVersion, and the Update fails
   with 409 "the object has been modified". The probe (Verification 1)
   shows the 409. The controller already retries its own status write.

No log of the f278 failure was kept, so which of the three it was is not
known; the fix removes all three.

## Phases

### Phase 1: the suite

1. `controllers/oidcclient_controller_test.go`: the shared wait is 60 s
   instead of 10 s, with a comment that names the PBKDF2 cost. A passing
   wait returns as soon as its condition holds, so this costs nothing
   when the suite passes; 60 s is also past the controller's 30 s requeue
   after a failed write.
2. `controllers/suite_test.go`: the manager starts with no metrics
   listener (`metricsserver.Options{BindAddress: "0"}`).
3. Same spec file: the update re-reads the client and retries on conflict
   (`retry.RetryOnConflict`), as the controller does.
4. Same spec: after the update is read back, assert that the controller
   reconciled it, by waiting for the new redirect URI in the
   `authelia-config` ConfigMap. The spec's name claims a reconcile; it
   checked only the API server's echo before. The wait uses
   `Eventually(func(g Gomega) {...})` with the `Get` error asserted, so a
   failure names it instead of showing an empty string.

## Non-goals

No change to the controller, the Makefile or the workflows. The PBKDF2
cost on every reconcile is a controller performance question, outside this
ticket (reported as a leftover).

## Verification

1. input: a throwaway probe spec (not committed) that, once the client is
   Ready, writes its status with a `LastSyncedAt` one hour ahead and then
   does the old bare Update of the stale copy → expected: 409 Conflict; then
   the new re-read and retry form, with another distinct status write
   between its Get and its Update on the first attempt only → expected:
   succeeds on the second attempt. → actual: 409 "Operation cannot be
   fulfilled ... the object has been modified"; the retry form succeeded
   with attempts = 2.
2. input: the compiled controllers suite (`go test -c -race`, run with
   `-test.count=1`, so no cached result) with `KUBEBUILDER_ASSETS` from
   `make envtest-assets`, 20 times, with 16 CPU burners on a 12-core host,
   first on the old suite, then on the new one, each time with the new suite
   looping beside it (it binds no port) → expected: the old failure count is
   recorded with each failure's reason (timeout, `:8080`, 409); the new suite passes 20 of 20 (`pass=20 fail=0`, and
   the loop exits 0: it ends with `[ "$fail" -eq 0 ]`). → actual: old 0 of
   20 (every failure a 10 s timeout, 1 to 3 specs a run, "Should reconcile
   on updates" in all 20; no `:8080` or 409 failure); new 20 of 20, loop
   exit 0; companion 35 of 35. Load average 33 to 68.
3. input: two new suites started at the same time → expected: both pass
   (the old suite fails one of them on `:8080`). → actual: old, one exit 1
   with `address already in use`; new, both exit 0.
4. input: `make test` in the worktree → expected: exit 0. → actual: exit 0;
   the controllers package ran (coverage 78.9%, 18.8 s).
5. input: the new spec with the Update unchanged, but the ConfigMap
   assertion looking for a URI that is never appended (not committed) →
   expected: the earlier steps pass and the ConfigMap wait fails after
   60 s. → actual: `Timed out after 60.001s ... to contain substring
   ...-never-appended`, at the ConfigMap step.
6. input: 5 verbose runs of the new suite under 16 burners and `-race`
   (`tests.holds-under-load`) → expected: the slowest wait is under half of
   60 s. → actual: 5 of 5 pass; slowest wait 16.6 s ("Waiting for Ready
   status").

## Code review

- authelia-oidc-operator: lang:go (backend, unix and tui left out: two test files, no product or command-line change)

## Full reviews (reference)

- Round 1, plan-review-backend (sonnet): approve-with-changes, 36k, 31 s. 1 high: no baseline, test cache; 2 medium: "a requeue" unsupported; 3 medium: no check that the ConfigMap wait can fail; 4 low remove: release-step sentence. All accepted.
- Round 1, plan-review-language go (sonnet): approve-with-changes, 29k, 54 s. 1 medium: ConfigMap wait below the 30 s requeue (40 s); 2 medium: `-count=1`, baseline, `-race`; 3 medium: probe never drove the retry path. All accepted.
- Round 1, plan-review-platform (sonnet): approve-with-changes, 30k, 22 s. 1 high: test cache. Accepted, merged into Verification 2.
- Round 1, plan-review-tui (sonnet): approve-with-changes, 14k, 17 s. 1 medium: test cache; 2 low: `Eventually(func(g Gomega))` names the Get error. Both accepted.
- Round 1, plan-review-unix (sonnet): approve-with-changes, 13k, 14 s. 1 low: the loop exits 0 on failures. Accepted.
- Round 2, plan-review-backend (sonnet): approve-with-changes, 18k, 14 s. 1 high: Verification 4 failed at the wrong step. Accepted.
- Re-run, plan-review-backend (sonnet): approve, 19k, 5 s, on the final body.
- Delta after implementation (two more causes found), plan-review-backend (sonnet): approve-with-changes, 33k, 18 s. 1 medium: Verification 2 lacks the second suite; 2 medium: title, Picture and summary named one cause. Both accepted.
- Delta, plan-review-language go (sonnet): approve-with-changes, 41k, 23 s. 1 medium: companion suite and failure reasons; 2 low: title and Goal. Both accepted, merged with backend's.
- codex: not run (a ticket session in a drive).

<!-- panel: repos=authelia-oidc-operator adds= reviewers=backend,lang:go,platform,tui,unix body-sha=dc6b37a4899c -->
