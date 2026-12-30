# Kryvola

This repository is the active checkout for Kryvola development.
The [cutover record](docs/migration/cutover.md) maps the roadmap and legacy links.
The [baseline](docs/migration/baseline.md) records the source revisions,
qualification evidence, and issue order for the import.

On Linux, use the toolchain versions listed in the baseline. Install Python 3,
Node from `spec/.node-version`, pnpm 12.5.1, uv with uvx, and Rustup for the
native components. Then run:

```sh
./kryvola setup
./kryvola check
```

The root check selects affected gates. Pass component names such as
`./kryvola check spec ml` to choose a subset, or use `./kryvola check --all`
for the full checkout matrix. See [checkout verification](docs/migration/checks.md).
Platform's conformance extra installs Fabric from this checkout.
[Packaging and historical replay](docs/migration/packages.md) explains how to
verify the installed wheels and replay the original published inputs.

After editing a contract, run `./kryvola contracts` once. It regenerates and
stages the same outputs for all consumers. Native regeneration uses the
existing pinned Docker build when its inputs change. Commit the authored
changes and generated outputs together.

`./kryvola candidate` assembles a local development candidate from a clean
committed tree using the existing package builders. `./kryvola dev infer` runs
real owner-to-owner inference from working edits and cleans up the fixture. See
[local candidates](docs/migration/candidates.md) and
[M1 qualification](docs/migration/qualification.md).
The [coordinated release dry run](docs/migration/release-dry-run.md) binds
owner selection to the manifest of one installed candidate from `main`.

The existing M1 acceptance covers asynchronous local development.
Production remains disabled.
