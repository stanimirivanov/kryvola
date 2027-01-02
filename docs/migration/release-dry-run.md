# Select installed roles without publishing

Use the successful Worker containment **push** run for the current canonical
main commit. Its clean qualification is the preparation step. Read the
qualification_sha256 from its job summary and review the m15-qualification
artifact. The qualification index binds the exact manifest, M0, envelope and
case evidence. The manifest includes the owner, SDK, daemon and worker hashes.
A PR run, dirty development build or status probe cannot supply this evidence.

The repository owner can select those exact bytes with one dispatch.

```sh
gh workflow run m1-release-dry-run.yml --ref main \
  -f worker_run=RUN_ID -f qualification_sha256=INDEX_SHA256
```

This replaces the previous prepare and select inputs. The workflow retains
full checks and requires the same clean source, worker workflow, repository,
run attempt and evidence hashes. If main has moved, use fresh evidence.
The trusted workflow fetches the run record directly from GitHub with read
permissions. No package bytes or publication credentials are needed.
Keep both run links and selection.json. Production and distribution stay
disabled even on successful selection.

To recheck downloaded metadata in the matching clean checkout, run
`cargo run --locked -p xtask -- dry-run DIRECTORY INDEX_SHA256`. This checks
internal consistency and prints selected=false. Local output alone cannot
authenticate an owner selection. Trust only the canonical workflow artifact.

## Historical replay

The previous image and wheel claims remain tied to the original coordinated
release under platform/evidence/migration/coordinated-release. Use its recorded
source and original verification tools for historical replay. See the
[baseline](baseline.md). Do not use that archive for installed role selection.
