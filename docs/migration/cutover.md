# Kryvola repository cutover

Use the [canonical repository](https://github.com/stanimirivanov/kryvola) for
development, issues and PRs. Verify with `./kryvola check` from that checkout.
Track M2 work in [M02 - Evidence and measured scale](https://github.com/stanimirivanov/kryvola/milestone/3).
The [accepted roadmap](../../spec/docs/kryvola-implementation-plan-v2.md) still
defines the KRY identifiers, scope, dependencies and independent profile gates.

| Roadmap items | Owning paths |
|---|---|
| KRY-025, proof statements and release requirements | [`spec/`](../../spec) |
| KRY-026 and KRY-027, input validity and SP1 | [`engines/`](../../engines) |
| KRY-028 and KRY-029, evidence scheduling and release enforcement | [`fabric/`](../../fabric) |
| KRY-030 and KRY-031, optional zkVM and GPU qualification | [`engines/`](../../engines) |
| KRY-032, optional bulk transport | [`fabric/`](../../fabric) |
| KRY-033, independent CKKS compute profile | [`engines/`](../../engines) |
| KRY-034, CKKS release and owner query policy | [`ml/`](../../ml) |
| KRY-035, Ray resilience and capacity evidence | [`platform/`](../../platform) |

The five source repositories had no open M2 issues at cutover. The open
[Spec M1 closeout issue](https://github.com/stanimirivanov/kryvola-spec/issues/85)
and its [documentation PR](https://github.com/stanimirivanov/kryvola-spec/pull/86)
remain historical references in Spec. The language pilots retain their
[own milestone](https://github.com/stanimirivanov/kryvola/milestone/2).

## Qualified evidence

- The [M1 qualification index](../../platform/evidence/migration/m1-qualification/qualification.json)
  binds two installed inference requests, 16 recovery cases, 10 disclosure
  cases and both isolation fixtures to the tested tree, candidate, component
  manifests, OCI configuration and policy. The report directory contains the
  five files identified by the index. [PR #25](https://github.com/stanimirivanov/kryvola/pull/25) · [Hosted run](https://github.com/stanimirivanov/kryvola/actions/runs/46782649688)
- The [coordinated manifest](../../platform/evidence/migration/coordinated-release/coordinated.json)
  and [selection receipt](../../platform/evidence/migration/coordinated-release/selection.json)
  retain the exact installed inputs and owner-selected SHA-256
  `5fac4fb7a8461c33dc669bee9fcce81c61eac805b61c8ac3fec2f4885ace66f8`.
  The dry run transferred metadata only and denied distribution.
  [Prepare run](https://github.com/stanimirivanov/kryvola/actions/runs/46797759440) · [Selection run](https://github.com/stanimirivanov/kryvola/actions/runs/46802451052)
- The [original M1 record](../../platform/evidence/migration/historical-m1/record.json)
  and [archive](../../platform/evidence/migration/historical-m1/qualification-reports.tar.gz)
  retain all 34 original members at archive SHA-256
  `936e00e2c79eb7a0637a9b07b0327bcbd46615106113b5ea0eabe8cd31ce25bf`.
  Keep the original runs and subject hashes for historical replay.
  [Spec closeout](https://github.com/stanimirivanov/kryvola-spec/blob/cc13315c9a012d501f11002be3cbb542642c706e/docs/m1-closeout.md)
- The established M0 and M1 admission tools verified the original publisher
  signatures and locked subject bytes. The [download inventory](../../platform/evidence/migration/historical-release-assets.json)
  lists all 150 assets across 15 legacy releases whose public download bytes
  matched their GitHub asset sizes and SHA-256 values before archival.
  The [baseline](baseline.md#m1-evidence-and-published-inputs) retains the
  original release pins. [M0 closeout](../../spec/docs/m0-closeout.md)

Warm local gate samples, two runs per change class, had approximate medians of
0.21 seconds for docs, 1.67 seconds for the SDK and 27.10 seconds for all core
checks selected by a shared contract input. Docs and SDK selection omit SP1.
The hosted qualification spent 25m 18s building the package set and completed
in 1h 18m 43s including live suites. Those measurements have different cache
and host conditions from the [legacy baseline](baseline.md#friction-measurements).
The same-checkout gate uses zero intermediate Kryvola releases, downloads or
hand-edited consumer pins. The additive contract check exercises a staged
fixture. An end-to-end live sample of a new compatible public contract change
and a controlled cold-setup comparison remain unmeasured.

## Historical namespaces

Original releases, links and issues remain in their GitHub namespaces.

| Component | Original releases | Original issue tracking |
|---|---|---|
| Spec | [Releases](https://github.com/stanimirivanov/kryvola-spec/releases) | [Issues](https://github.com/stanimirivanov/kryvola-spec/issues) |
| Engines | [Releases](https://github.com/stanimirivanov/kryvola-engines/releases) | [Issues](https://github.com/stanimirivanov/kryvola-engines/issues) |
| Fabric | [Releases](https://github.com/stanimirivanov/kryvola-fabric/releases) | [Issues](https://github.com/stanimirivanov/kryvola-fabric/issues) |
| ML | [Releases](https://github.com/stanimirivanov/kryvola-ml/releases) | [Issues](https://github.com/stanimirivanov/kryvola-ml/issues) |
| Platform | [Releases](https://github.com/stanimirivanov/kryvola-platform/releases) | [Issues](https://github.com/stanimirivanov/kryvola-platform/issues) |

## Rollback and scope

Revert code in the canonical repository. For a stateful rollback, pause new
admissions and preserve the registry, immutable artifacts and Temporal
histories. Verify the target runtime can read the stored schema, replay its
Temporal histories and interpret its crypto objects and exact release grants
before it takes ownership. Preserve cancellation fences, result selection and
disclosure state. Keep the affected queue idle if those checks fail.

The accepted scope remains asynchronous local development with owner custody
and confidentiality-only CPU TFHE. Production and every unqualified profile
remain disabled. The coordinated workflow has read-only repository permissions.

## Disposable offline transition rehearsal

This is a historical replay of one disposable deployment. It never switches
the default, enables production or authorizes distribution. Treat missing
evidence and unknown environments as blocked. If existing data needs live
continuity, stop and plan an offline importer for all rows, signed decisions,
pins, tombstones and verified bytes. Preserve the authoritative old environment
and its proofs. Never use a real volume for this exercise.

Run from the root on a supported local filesystem.

```sh
cargo run --locked -p xtask -- drain crates/xtask/tests/fixtures/disposable-drain.json 81c505ae3894b00499d20444687ff57de91fe9dad4cab0827675d618ec9e2470
```

The command checks the exact [inventory](../../crates/xtask/tests/fixtures/disposable-drain.json) against the
external pin and requires two equal snapshots. It creates an empty private
SQLite root and tests the old operation and epoch against local control
with a new tenant and principal, then with the old tenant label. Neither
status nor cancellation may issue a grant. Reopen and verify the tables
are still empty. The control test uses a fixture peer. The installed UID
and systemd checks run separately. No live cutover follows from a pass.

### How the historical evidence was obtained

1. Use the legacy Platform Stack lifecycle on a fresh generated project with
   a verified development candidate. This run used source
   `7e079bf969211a113fa4d8546b88a0bfd8b4075f`. Its candidate hash is in
   the inventory. It was ineligible for admission.
2. Run the existing owner-to-owner qualification once with a fresh request
   ID. Wait for the Temporal result RELEASED, signed disclosure, broker
   convergence and owner reference match. Stop the owner and runtime
   services in that disposable project and verify both have stopped.
3. Require an empty running-workflow list in the default Temporal namespace.
   Collect [the read-only inventory](../../crates/xtask/src/drain.sql)
   with Stack.sql. Stop the remaining workflow, messaging, engine and Ray
   writers, verify their absence and repeat both reads. Check the two
   pinned inputs and the selected output against finalized uploads. Retain
   the key context commitment only. No owner key material leaves custody.
4. Save the two observations as compact, sorted JSON with the project ID,
   fresh namespace, candidate pin, continuity declaration and measured
   outcomes. Keep its digest independently. Clean up only the test-owned
   fixture via Stack.close after the ownership check. The checked-in
   capture allows offline validation after the legacy stack is retired.

The legacy fixture drained to completion before admission closed. No
unfinished history was transferred. Other inventory shapes require separate
review. After the first new write, stop admission and recover forward on the
same ledger using [offline recovery](offline-recovery.md). A binary rollback
requires compatible schema and authority. Never resume from a stale copy.

## Rust default

The operator confirmed for #84 that there are no external Python or remote
clients, broker subscribers or other consumers and no installation needs
data continuity. This decision covers this local development cutover only.
The old Platform inference and isolation fixtures still import ML helpers.
Platform recovery and inference still call the Fabric notification entry
point. Those callers and the Fabric broker consumer belong to the historical
comparison suite. Replay the old commands at
`a86f49f68ec2f60f0a8f61d0eaa72d530ada3024` on a separate disposable host.
The [successful main run](https://github.com/stanimirivanov/kryvola/actions/runs/53253405257)
produced qualification SHA-256
`ca30f4096e90e5815e2fc7a65ae566704b7cfcd28883e74d699eccc5a4c730ee`.
It exercises the replacement roles. It grants no publication rights.

Follow the [root instructions](../../README.md) to create a fresh installation.
The local profile needs none of Temporal, Ray, Redpanda, PostgreSQL, remote
object storage, SPIFFE or Kubernetes. Unsupported hosts and missing systemd
or owner facilities must fail. There is no automatic legacy fallback.
Replace the Python remote client with the Rust SDK and authenticated local
socket. Keep owner secrets on the owner side. Use the
[installed pair](../../crates/sdk/src/serial.rs) for a complete example.

1. Encrypt with `Encrypted::encrypt`, prepare the exact operation, obtain
   owner approval for `approval_request()` and call `authorize`.
2. Call `client.submit(&submission)`. On a lost response use
   `client.resume(&submission)` with the same live submission. Preserve the
   handle for reconnect. Never generate another operation to retry.
3. Observe with `client.status(&handle)` or bounded `wait`. A timeout leaves
   the operation live. To request cancellation use `client.cancel(&handle)`
   and check durable status. Selection alone grants no disclosure.
4. Use `release` with the exact approval and trusted public key, then
   `fetch` with the signed packet and verify locally with `open` using the
   owner executable, custody root and slot.

Before first writes confirm the old writer is stopped and the disposable
rehearsal above still applies. Never reuse old credentials or volumes.
If the inventory changes, stop and reconcile before cutover. Before new
writes revert to the preserved revision after reconciling outstanding effects.
After writes recover forward on the same ledger following
[offline recovery](offline-recovery.md). Never start a second writer.
