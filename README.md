# Kryvola

This repository is the active checkout for Kryvola development.
The [cutover record](docs/migration/cutover.md) maps the roadmap and legacy links.
The [baseline](docs/migration/baseline.md) records the source revisions,
qualification evidence, and issue order for the import.

The default is asynchronous local development on x86-64 GNU/Linux.
Start with Git, Rustup, the pinned Rust toolchain and native build tools.
The installed path uses local IPC, SQLite, files, a user credential store
and systemd isolation. Production and distribution are disabled.

## Rust development run

On a disposable x86-64 Linux host with the pinned Rust toolchain, run
these commands from the checkout. Use a new destination on the same
filesystem under a trusted parent accessible to the fixture owner.

```sh
./kryvola setup
dest="$(mktemp -d /var/tmp/kryvola.XXXXXXXX)/development"
chmod 755 "$(dirname "$dest")"
pin=$(./kryvola dev build "$dest" "$(id -u)")
./kryvola dev verify "$dest" "$pin"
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
KRYVOLA_DISPOSABLE_PAIR=1 ./kryvola dev infer "$dest" "$pin"
```

The development manifest cannot qualify, even on a clean tree. Use the
[clean package path](deploy/local/README.md) separately. Production and
distribution stay disabled.

Use `./kryvola candidate DEST UID` for a clean installation and the
[read-only release dry run](docs/migration/release-dry-run.md) for metadata.
See [SDK migration and recovery](docs/migration/cutover.md#rust-default)
before writing data.

## Checkout checks

Run `./kryvola check` for affected verification. During migration, explicit
component checks and historical replay still need Python, uv, Node and pnpm
as listed in the [baseline](docs/migration/baseline.md). Run
`./kryvola setup spec engines fabric ml platform` for those checks.
See [verification](docs/migration/checks.md) and [contracts](docs/migration/contracts.md).
