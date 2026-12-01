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

Package-first M1 inference still runs through `./kryvola dev infer`. The full
recovery, disclosure, and isolation campaigns are separate qualification gates.
