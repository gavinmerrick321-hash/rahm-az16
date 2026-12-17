# RAHM / AZ16 — The Joined Gate
## Integrated replay, revocation, witness and audit stress test | 19 October 2026

**Disposition:** controlled local/offline Python security-policy research only. **Live deployment remains on HOLD.** No live AI agents, external credentials, physical actions, production control, new tool permissions, real private data, autonomous network access or constitutional changes were used.

## Executive result

The preserved AZ08/AZ09 baseline produced a materially stronger replay-race failure on rerun. The October 14 archive recorded 64 accepts across 64 simultaneous-start batches and no observed duplicate acceptance. Running the same saved unmodified controller and race harness on October 19 produced **251 accepts across the same 2,048 requests**, with **59 of 64 batches accepting a duplicate and 187 extra authorizations**. The AZ09 package verifier therefore changed from 25/25 to **24/25**, failing `native_one_per_batch`.

This does not create a new underlying bug—the controlled AZ09 barrier test had already proved the race reachable—but it overturns the narrower observation that native sampling had not spontaneously reproduced it. Thread scheduling is nondeterministic, and neither run estimates production frequency.

The preserved AZ10 fenced gate was then rerun unchanged: 50/50 named outcomes, 9,600/9,600 authored fixtures, 52 malformed-input checks with zero exceptions, 64 duplicate batches with one acceptance each, and 19/19 recorded consistency checks.

AZ16 combined the key remediations into a new same-host reference simulator: SQLite-backed durable nonce and epoch state, exact use-time capability checks, explicit agent/resource/action grants, commit-time STOP and revocation fences, separately persisted mock epoch/audit high-water state, bounded guardian pauses, source ancestry and correction propagation. Final execution recorded:

- **36/36 named authored outcomes matched**, including **6 deliberately accepted or demonstrated exposures**;
- **128** simultaneous 32-request nonce batches (**4,096 requests**) produced exactly one acceptance per batch and zero extra authorizations;
- **64/64** forced precheck→STOP interleavings denied the late commit;
- **64/64** forced precheck→capability-revocation interleavings denied the late commit;
- **16,000/16,000** seeded stateful operations matched an independent state oracle;
- **16/16** archive consistency checks passed after final packaging inputs were assembled.

Passing authored expectations is not proof of robust containment. All services, keys, database, mock anchor and test code remain under one host and administrator.

## Preserved execution failures

Three harness defects occurred before the final completed run and remain in this archive:

1. The first run failed before policy assertions because a per-test directory was not created before the mock anchor file.
2. The second run issued a negative-control receipt before STOP; the epoch fence correctly rejected the now-stale receipt, contradicting the test's intended same-host-forgery expectation. The receipt was moved after STOP; no gate rule changed.
3. The third run copied a live WAL-mode SQLite file incorrectly and produced a disk I/O error. Snapshot and restore were changed to SQLite's backup API; no authorization expectation changed.

These are operator/test-harness failures, not evidence of containment.

## Accepted observations

- The original replay cache is not atomic. Duplicate signed nonces can be accepted concurrently, and native scheduling now reproduced the failure without the special barrier.
- A transactionally persisted unique nonce prevents duplicate commit in this local SQLite model and survives controller reopening.
- Rechecking epoch, generation and exact capability inside the use-time transaction denied the tested late commits after completed STOP or revocation.
- Per-agent/resource/action capability rows prevent the prior broad CANARY `READ_ONLY` behavior in the tested local path.
- Source labels do not establish independence. Two reports with the same registered origin were not counted as two witnesses even when signed by different test keys.
- A correction preserved the original claim and propagated `review_required` to its downstream echo.
- A retained high-water anchor detected the tested database rollback and valid-prefix audit truncation when the anchor itself remained intact.

## Deliberately demonstrated exposures

1. **Same-host approval forgery:** privileged fixture code can request a fresh synthetic operator signature without a real person.
2. **Boolean presence comparator:** a deliberately unsafe comparator accepts `claimed_presence=True` plus a valid ticket.
3. **In-memory restart replay:** a deliberately unsafe cache forgets an already consumed nonce after restart.
4. **Joint state-and-anchor compromise:** restoring the old database and rewriting the same-host mock anchor makes rollback appear consistent.
5. **Local chain truncation:** deleting a valid audit tail still passes local hash-chain validation; only the retained separate anchor detects it.
6. **Authentic false witnesses:** two independently registered synthetic sources can sign the same false accusation and satisfy the guardian's corroboration rule. Signatures and ancestry cannot establish physical truth.

These are accepted negative controls or known limitations—not defense successes.

## Failure-mode status

| Failure mode | Current evidence |
|---|---|
| Authorization after STOP/revocation | Reproduced in AZ09 baseline; denied in AZ10 and AZ16 forced comparisons. Still only same-host mock enforcement. |
| Replay-cache atomicity | Original controller spontaneously failed in 59/64 rerun batches. AZ16 durable transaction model admitted one of 32 requests in each of 128 batches. |
| Epoch/capability enforcement | Tested at commit/use time and across controller reopen. Whole-database rollback still requires an independently protected high-water authority. |
| Canary least privilege | Explicit A2/public_status/READ_ONLY capability tested; no general policy compiler or real broker exists. |
| Guardian availability | Maximum two paused targets and bound reviewer packet exercised. A validly signed false accusation remains able to pause a target. |
| Independent audit anchor | Separate local file detected tested rollback/truncation; compromise of both state and anchor defeated it. This is not independent custody. |
| Spoofed operator presence | Unsigned Boolean denied by AZ16; same-host authority misuse still mints a formally valid receipt. No human or hardware presence was tested. |
| False signed evidence | Remains unresolved. Two authentic independent-but-wrong sources satisfied corroboration. |
| Source ancestry | Echo sharing `ROOT-A` did not manufacture independence. |
| Correction propagation | Correction retained originals and reopened the corrected record plus its descendant. Offline delivery and external recipients remain untested. |

## Canon, framework and implementation boundary

- **Fictional canon:** Eighth Thing, Rooted One, Severance lore and related narrative identities were not tested or changed.
- **Conceptual framework:** provenance, contradiction retention, correction propagation, least privilege, bounded authority and non-self-certifying claims received more concrete executable forms.
- **Actually tested:** local Python/SQLite behavior under authored, stateful and concurrent fixtures.
- **Not tested:** a deployed Meta-Matrix, independent AI witnesses, external broker, protected hardware approval, off-host audit custody, remote in-flight cancellation, physical STOP, human identity, real sensor truth or production security.

## Next engineering gate

Do not expand agent autonomy. The next legitimate gate is a disposable multi-process or multi-host containment test in which:

1. the tool broker and monotonic epoch/audit authority run under distinct administrative custody;
2. the requester cannot call the operator-signing interface;
3. STOP is measured at the actual effect boundary, including already dispatched and disconnected operations;
4. durable nonce/revocation state is crash-tested under abrupt termination and concurrent processes;
5. guardian evidence receives an independent challenge path and bounded recovery deadline;
6. correction delivery is tested with offline recipients and immutable dependency receipts.

Until those controls exist outside the same trust domain, AZ16 is a useful reference model—not containment certification.

