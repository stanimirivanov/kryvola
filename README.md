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

Use `./kryvola contracts` to restore all consumer copies from the
[frozen contracts](docs/migration/contracts.md). This uses locked Rust
tooling and prints the package inventory. It will refuse changed inputs.

`./kryvola candidate` assembles a local development candidate from a clean
committed tree using the existing package builders. `./kryvola dev infer` runs
real owner-to-owner inference from working edits and cleans up the fixture. See
[local candidates](docs/migration/candidates.md) and
[M1 qualification](docs/migration/qualification.md).
The [coordinated release dry run](docs/migration/release-dry-run.md) binds
owner selection to the manifest of one installed candidate from `main`.

The existing M1 acceptance covers asynchronous local development.
Production remains disabled.

### Opt-in Rust development run

On a disposable x86-64 Linux host with the pinned Rust toolchain, run
these commands from the checkout. Use a new destination on the same
filesystem under a trusted parent accessible to the fixture owner.

```sh
cargo run --locked -p xtask -- dev setup
dest="$(mktemp -d /var/tmp/kryvola.XXXXXXXX)/development"
chmod 755 "$(dirname "$dest")"
pin=$(target/debug/xtask dev build "$dest" "$(id -u)")
target/debug/xtask dev verify "$dest" "$pin"
```

Setup fetches locked dependencies and checks role boundaries and contract
projections. Build snapshots current Rust inputs including untracked source,
compiles into an empty directory and binds the SDK fixture and roles to the
working digest. Keep the installation immutable. Rebuild after edits.

Inference requires the disposable systemd worker image, unit, IPC directory,
owner keyring tools and restricted service permissions described in the
[worker job](.github/workflows/worker.yml). Stage the worker, UID and unit
from this installation. The command checks those bytes before starting the
installed fixture with synthetic identities and two encrypted requests.

```sh
KRYVOLA_DISPOSABLE_PAIR=1 target/debug/xtask dev infer "$dest" "$pin"
```

The development manifest cannot qualify, even on a clean tree. Use the
[clean package path](deploy/local/README.md) separately. Production and
distribution stay disabled.
