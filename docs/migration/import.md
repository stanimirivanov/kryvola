# Source history import

[Migration 02](https://github.com/stanimirivanov/kryvola/issues/2) places
the five [baseline trees](baseline.md#import-inputs) under `spec/`,
`engines/`, `fabric/`, `ml/` and `platform/`. The Git tree ID at
each prefix matches the original root tree. That preserves every tracked
path, blob and mode, including licenses and generated files.

The import has the original source commits as ancestors. The additional
Spec closeout commit, `cc13315c9a012d501f11002be3cbb542642c706e`, is
reachable through the import merge and keeps its original tree and
qualification archive. The Spec subtree is still the selected Spec main
tree. Original PR, evidence and release URLs are in the baseline.

Land the import with a GitHub **merge commit**. Squashing or rebasing the
import would drop source ancestry. Verify all five original commits and
the closeout commit with `git merge-base --is-ancestor <commit> HEAD`.
Verify each component import with `git rev-parse HEAD:<component>`
against the baseline root tree.

## Path assumptions to carry into the next issues

| Area | Import finding |
|---|---|
| CI | Component workflows sit under each component's `.github/workflows/`. GitHub runs workflows from the repository root. Move the relevant entry points to root workflows with explicit workdirs as the setup and CI issues land. |
| Tools and archives | Component runners generally derive paths from the script or manifest location. Spec `tools/release.mjs` uses `git archive` and `git show` with pre-import paths. Fabric, ML and Platform release helpers use `git ls-files` to stage package inputs. Scope each input inventory to its component. |
| Docker contexts | Engines container recipes, Fabric Ray packaging, Spec native and conformance containers, and Platform Compose use component-relative paths. Preserve their input and ignore-file scopes when invoking them from root. |
| Source identity | Fabric, ML, Engines and Platform use the checkout's commit and cleanliness for provenance. New candidates need the monorepo commit and scoped input inventory. Historical publishers and their subjects retain original identities. |
| M1 reports | Platform `tools/m1_envelope.py` compares harness file paths and hashes to the source tree. Historical measurement checks need the original revision and paths. New runs produce new evidence. |

This import preserves the source and Git history. Build, qualification,
and production status follow the existing component evidence and the
subsequent migration gates.
