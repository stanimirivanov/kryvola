# Select a coordinated M1 candidate

Run the read-only workflow on canonical `main` as the repository owner.

```sh
gh workflow run m1-release-dry-run.yml --ref main -f operation=prepare
```

The prepare job builds the same-checkout Engine, Fabric and ML package set.
It verifies every subject, the local image's OCI configuration and the source
tree. The job starts the installed roles and performs two real encrypted owner
requests on the same services. The manifest binds that evidence to the exact
source, component subjects, contract inputs, toolchains and CPU TFHE local
development profile. Every build and cache admission reruns the offline component validators
against the installed packages. The Engines contract archive, Fabric runtime
and role wheels, and ML wheel must agree with the same generated and native
inputs. The Actions artifact contains `coordinated.json` only. It embeds the
three component manifests, their hashes and the exact subject inventories.

Get the prepare run ID and the manifest SHA-256 printed by that job. Select the
exact bytes with a separate owner dispatch.

```sh
gh workflow run m1-release-dry-run.yml --ref main -f operation=select \
  -f prepare_run=RUN_ID -f manifest_sha256=MANIFEST_SHA256
```

Selection checks the canonical repository and workflow, main branch, successful
run, owner identity and run attempt against the GitHub Actions API. It then
checks the artifact binding, archive digest and supplied manifest digest.
Selection recomputes the candidate and component manifest hashes, matches each
subject inventory and checks the common source and projection. Selection has
no access to the package bytes. Use a fresh prepare run for older dry runs
which lack the embedded component evidence.
The resulting `selection.json` records the prepare run and digest selected by
the owner. Keep its run link alongside the prepare run link and manifest.

Both jobs keep production disabled and distribution denied. The workflow has
read-only repository permissions and carries no package bytes between jobs.
The [full live suite](qualification.md) qualifies recovery, disclosure and
both isolation fixtures. Historical published packages still use their original
publisher verification and pins in the [baseline](baseline.md).
