# Kryvola

Kryvola is consolidating its private inference code into this repository.
The [migration plan](docs/migration/plan.md) describes the cutover.
The [baseline](docs/migration/baseline.md) records the source revisions,
qualification evidence, and issue order for the import.

On Linux, use the toolchain versions listed in the baseline. Install Python 3,
Node from `spec/.node-version`, pnpm 12.5.1, uv with uvx, and Rustup for the
native components. Then run:

```sh
./kryvola setup
./kryvola check
```

Pass component names such as `./kryvola check spec ml` to run a subset. The
current root check runs the full Spec check and the original fast runtime checks.
The [verification inventory](docs/migration/baseline.md#verification-to-carry-forward)
lists the heavier qualification jobs that later migration steps bring across.
Platform's conformance extra installs Fabric from this checkout.
[Packaging and historical replay](docs/migration/packages.md) explains how to
verify the installed wheels and replay the original published inputs.

After editing a contract, run `./kryvola contracts` once. It regenerates and
stages the same outputs for all consumers. Native regeneration uses the
existing pinned Docker build when its inputs change. Commit the authored
changes and generated outputs together.

`./kryvola candidate` assembles a local development candidate from a clean
committed tree using the existing package builders. See
[local candidates](docs/migration/candidates.md).

The existing M1 acceptance covers asynchronous local development.
Production remains disabled.
