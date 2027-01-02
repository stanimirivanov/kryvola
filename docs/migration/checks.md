# Checkout verification

Run `./kryvola check` for checks affected by changes since the merge base with
`origin/main`, including staged, unstaged, and untracked files. Use `--base REV`
for a different comparison or `./kryvola check fabric` to choose a component
directly. `./kryvola check --all` runs all component checks and the SP1 guest,
measurement, and qualification checks. SP1 requires the existing Linux x86-64
Docker and protobuf prerequisites. CI also supports a full manual run.

General root documentation runs the entrypoint and diff checks. SDK and Fabric
changes cover their own component and Platform. Spec or shared tooling affects
the whole core matrix. SP1 inputs and toolchain changes run the pinned guest
build and both host checks. Deletes and both sides of renames participate in
selection. An unknown path or unresolvable diff selects all check jobs.

GitHub tests the PR merge revision and pushes to `main`. Every selected job
reports its identity and tested SHA. The **Required checkout checks** job
validates the exact current-attempt inventory and rejects failed, skipped,
cancelled, missing, and stale results for selected jobs. The SP1 hosts verify
the guest manifest before running. The check workflow uses read-only repository
permissions.

The same summary requires the installed worker job for every change except
a known diff limited to README.md and migration Markdown. Manual runs
always require it. The reusable job exercises `./kryvola candidate DEST UID`
and `./kryvola dev infer ROOT PIN` on a disposable Linux host. The
qualification index belongs to the calling Monorepo checks run.
Standalone worker runs cannot supply release evidence.

## Full checkout checks

Use the manual Monorepo checks workflow on a clean revision to run every
gate from `tools/checks.py` plus the three SP1 stages. The main-only release
dry run calls that same workflow after admission. Both preparation and
selection require a successful summary from that dispatch. The summary
rejects reports from a different revision, run or attempt. Rerun **all**
jobs after a failed full run so that every report belongs to the new attempt.

For local diagnosis use `./kryvola check --gate ml-full`, for example.
`./kryvola --help` lists the gate names. Native qualification requires
clean source and fresh build targets. The full Platform reference checks
need Linux Docker, the pinned historical downloads and GitHub read access.
They exercise published M1 inputs. The installed same-checkout qualification
still binds its own candidate and suite evidence separately. No checkout
check grants release permission.

## Rust product workspace

Use Rust 1.98.1 with rustfmt and Clippy. The entrypoint suite runs
`cargo fmt --all -- --check`,
`cargo clippy --locked --workspace --all-targets -- -D warnings` and
`cargo test --locked --workspace` at the checkout root. The root lock covers
only product workspace members. Run the existing reference checks from their
component directories with their own locks.

To inspect role boundaries alone, run `cargo run --locked -p xtask -- roles`.
It resolves each member separately on the host, including normal and build
dependencies. Package names identify roles even for renamed dependencies.
Reserve `owner`, `owner-*`, `sdk` (also with a `kryvola-` prefix) and
`kryvola` for the owner domain. Review any new feature grants when adding
members. The initial workspace contains only xtask and grants no features.

The reference CPU evaluator and owner crypto use TFHE 1.8.1 with integer,
shortint, software-prng and zk-pok resolved on Linux. Only the evaluator's
test graph includes owner crypto. Keep those reference workspaces separate
until the corresponding callers move. Recheck each graph from its directory
with `cargo tree --locked -e normal,build --prefix none --format '{p}|{f}'`.

## Historical foundation checks

Run `cargo run --locked -p xtask -- foundation` to validate the pinned
[M0 records](../../crates/xtask/m0.json) offline. The command checks the
ratified nonproduction subject, approval and verification records, all
ten composition subjects, the disabled release fixtures and Platform's
earlier detached input pins. It reports the original Spec revision and run
for canonical and native cross-language results. No identities are
reauthenticated and no acceptance, distribution or deployment is granted.

Keep all successor dispositions in the command's report. The original
cross-language results and fake-only composition are historical evidence.
Rust contract inventory checks and the independent state oracle cover the
current checkout. Preserve the reference suites until their planned retirement.

### M0 parity during consolidation

After fetching locked workspace dependencies, run
`cargo run --locked -p xtask -- m0` from the repository root.
It checks the ten [M0 dispositions](../../spec/docs/m0-closeout.md),
maps the 22 frozen checkout gates and rejects an unknown or missing gate.
The original gate hashes identify the archived run. The current checks
verify contract copies, package inputs, disabled profile and dependency
permissions, and run the protocol, independent state and ML reference tests.

The worker job runs `target/debug/xtask m0 "$report" "$pin"` with the
verified envelope and probe environment before the disposable SDK edit.
Without those arguments the installed field stays null. Neither form
authorizes admission. The separate native, SP1, recovery, disclosure and
isolation jobs still need their own results for the corresponding scopes.

The original network and service outcomes are replayed from the pinned
archive. Their isolation denials include positive controls. The cluster
gate is historical under [ADR 0006](../../spec/docs/adr/0006-local-rust.md).
No current distributed, publisher or production claim follows from replay.
