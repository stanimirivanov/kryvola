# ADR 0006: Consolidate local inference on one trusted Linux host

Status: proposed for review, 30 December 2026. The owner approved the
[M01.5 plan](https://github.com/stanimirivanov/kryvola/milestone/4).
[Issue #32](https://github.com/stanimirivanov/kryvola/issues/32) owns this
decision. Record acceptance through the reviewed PR. Approval to implement
the plan grants no deployment or release permission.

Production and distribution remain disabled.
Cluster evidence is historical only.

## Context

The [v2 design](../kryvola-design-v2.md) and [roadmap](../kryvola-implementation-plan-v2.md)
describe a distributed deployment. The accepted [M1 envelope](../../../platform/docs/m1-supported-envelope.md)
covers serial asynchronous development with fresh owner keys on one host.
Maintaining several schedulers, service identities, language bindings and
package handoffs costs more than that deployment needs.

A Rust client for each existing service would retain those operating costs.
Running everything under one identity would give the worker access to owner
or registry state. Keep the trust boundaries while reducing service count.

## Decision

Use one product Cargo workspace and three installed binaries. Keep first-party
implementation, test drivers and build decisions in Rust. Keep declarative
formats, pinned third-party tools and native dependencies where needed.

- The owner runs `kryvola` with a typed SDK and a bounded private child for
  key operations. Only the owner account can access the local Secret Service
  session and custody directory. Keep recovery material separate.
- `kryvolad` owns the registry, artifact root, authorization and supervision.
  It stores durable decisions, references and pending work in SQLite. It
  receives no owner secret key. Keep plaintext out of control and worker logs.
- `kryvola-worker` runs the fixed CPU evaluator in a bounded child.
  Use separate Linux identities, private scratch space, restricted mounts,
  network and descriptors, and enforced cgroup limits. Fail startup if
  isolation is unavailable. Deny direct registry and artifact-root access.

Trust the host kernel, administrators, local persistent filesystem and
service manager. Authenticate both ends of local Unix sockets. Derive roles
from verified peers and trusted configuration. Check tenant, operation,
purpose, recipient, expiry and fence separately for each applicable action.
A UID alone grants no tenant authority. Shared identities and remote
clients fall outside this profile.

### Amend only the changed mechanisms

- [ADR 0001](0001-schema-authoring.md) remains the reference authoring
  process until parity. In the new profile, keep one authoritative external
  representation per format and typed Rust calls internally. Replace
  Effect and Redocly execution only after Rust checks reproduce canonical
  bytes, limits, negative vectors, stable tags and compatibility decisions.
  Preserve versioned signed formats. Never reinterpret historical signatures.
- [ADR 0003](0003-release-governance.md) remains a historical proposal.
  Replace separate consumer adoption and component publication for local
  work with one verified same-tree manifest. Bind exact installed roles,
  policy, tools, contracts and evidence. Keep immutable provenance,
  [solo-owner governance](0004-solo-owner-agentic-review.md) and clean
  admission. Dirty builds cannot qualify. Keep the main dry run metadata-only.
- [ADR 0005](0005-state-model-oracle.md) retains independent versioned
  graphs and complete trace comparison. Replace Effect export and separate
  distribution with checked local test data after bounded parity. The
  production reducer cannot supply its own expected results.

### Preserve authority across failures

Commit admission and pending work together. Rescan on startup and periodically.
Hints may be lost, duplicated or reordered. Keep the logical operation,
epoch, attempt fence, execution, approval and disclosure identities distinct.
Persist intent before launching a supervised unit. Reattach by verified
execution identity after a lost reply. Bound retries, checkpoints and history.
Fence uncertain executions before replacement. An expired epoch requires
explicit recovery. Never relaunch a selected result because a lease expired.

Publish verified bytes without replacement on one filesystem. Sync files
and directories before committing visible references and pins. Reconcile
orphans after restart. Bound scans and default to report-only reclamation.
Require durable SQLite commits, one writer, enforced foreign keys and
bounded contention. Compare race outcomes with PostgreSQL before promotion.

Commit cancellation and administrative fences before acknowledgement.
Accept one current signed result. Recheck approval, revocation, recipient
and policy at disclosure commit and on each fresh read. Preserve any
committed disclosure identity even when later reads become unauthorized.
Only the owner verifies and opens the exact result. A signed receipt
does not prove correct evaluation.

## Enforcement and current gaps

The following rows specify acceptance work. Each PR ID refers to
the M01.5 issue title. The original M1 checks remain the reference until replacement.

| Roadmap | Previous mechanism           | Required successor evidence                                                              | Tracking                 |
| ------- | ---------------------------- | ---------------------------------------------------------------------------------------- | ------------------------ |
| KRY-011 | SPIFFE and SPIRE             | Peer identity, scoped denial and replay tests under distinct accounts                    | PR17 PR44                |
| KRY-012 | S3 uploads and pins          | Bound streams, race publication, interrupt sync and protect pinned files                 | PR19 PR20 PR24 PR25 PR41 |
| KRY-013 | Owner wheel                  | Bounded native child round trip without Python or leaked credentials                     | PR14 PR54a               |
| KRY-014 | Owner agent                  | Restore both directions under fresh wrapping keys and reject a different plan            | PR15 PR16 PR43           |
| KRY-015 | Python SDK                   | Submit once, resume by handle, cancel, fetch and open using installed Rust roles         | PR36 PR37 PR39           |
| KRY-016 | Engine API                   | Evaluate real FHE-Q1 under grants, budgets and worker isolation                          | PR26 PR34 PR35           |
| KRY-017 | PostgreSQL                   | Compare contention, fences, crash recovery and stale snapshot refusal                    | PR21 PR22 PR23 PR32a     |
| KRY-018 | Redpanda                     | Recover pending work without hints and tolerate duplicates and reordering                | PR31 PR40                |
| KRY-019 | Temporal                     | Restart at committed transitions, retain logical identity and checkpoint twice           | PR32 PR35 PR43 PR46      |
| KRY-020 | Ray Jobs                     | Reattach after lost acceptance and keep physical outputs distinct                        | PR33 PR40                |
| KRY-021 | Python planner               | Match graph, sidecar order, digests and errors byte for byte                             | PR13                     |
| KRY-022 | Receipt and release services | Reject stale candidates and preserve one exact disclosure through revocation             | PR27 PR28 PR29 PR30      |
| KRY-023 | Compose and Kubernetes       | Verify installed Linux restrictions and working positive controls. Retire cluster claims | PR18 PR38 PR44           |
| KRY-024 | Packaged M1 qualification    | Run installed inference, all fault cases, measurements and evidence admission            | PR39 PR45 PR49 PR55      |

Retain the [reference reports](../../../platform/evidence/migration/m1-qualification/qualification.json)
stored at revision `f513c42`. Their tested source was
`49b27037268390518df804e85a7af949d9d64a60`. Reproduce the reference with
`./kryvola setup` at the root and
`uv run --locked --extra conformance python -m tools.m1_qualify` from
`platform` on a prepared clean host. For this documentation change run
`./kryvola check` at the root and `pnpm check` in `spec`.

The new runtime has no qualification yet. Require the following evidence
before switching the default.

- Reproduce all 16 [recovery cases](../../../platform/docs/m1-recovery.md)
  at the corresponding durable boundaries. Proven worker loss before
  receipt commit fails terminally. After commit, resume from the candidate
  without launching another evaluation.
- Compare all ten [disclosure cases](../../../platform/docs/m1-disclosure.md)
  with the independent oracle. Replace workflow rollover with durable
  checkpoint restarts. Observe blocked commits and failed acknowledgements.
- Replace both deployment fixtures with [role isolation checks](../../../platform/docs/m1-isolation.md)
  on the installed host. Verify expected denials and unchanged durable state.
  A missing route or unavailable service cannot prove authorization.
- Measure cold and warm services with fresh keys against the frozen
  reference. Retain failures, memory, bytes, cache uncertainty and throughput.
  Require 20 successes per state before reporting a conclusive p95.
  Keep assurance `CONFIDENTIALITY_ONLY` and computation integrity `UNPROVEN`.
- Inventory M0 and native checks before retiring any runner. Keep SP1
  qualification separate. Reject partial reports and mixed candidate identities.

## Consequences

The Rust SDK and local transport break Python and remote callers. The
monorepo owner must inventory callers and document migration before cutover.
The current broker worker in `fabric/crates/control-core/src/bin/fabric_runtime/messaging.rs`
publishes and consumes events. The workflow entry in
`fabric/src/kryvola_fabric/compute_activities.py` handles notifications.
External subscribers cannot be excluded from source inspection alone.
Block retirement until the operator accounts for those consumers.

Rehearse on separate disposable roots. Stop old admissions, drain or fence
in-flight histories and reconcile decisions, pins, tombstones and cleanup.
Keep old credentials invalid in the fresh namespace. If existing data needs
online continuity, stop and design an offline import before switching.
Never run two writers. Before new writes, revert to the preserved reference
after reconciling outstanding effects. After new writes, recover forward
on the same ledger. Refuse uncertain snapshot freshness or lost revocations.

The local profile makes no high availability, cluster, synchronous latency
or power-loss claim. Keep historical evidence tied to its source. Require
separate review for any change to security, distribution or production scope.
