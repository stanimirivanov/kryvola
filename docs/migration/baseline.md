# Monorepo migration baseline

Captured December 1, 2026 for [Migration 01](https://github.com/stanimirivanov/kryvola/issues/1).
The [accepted migration plan](plan.md) defines the sequence and acceptance gates.

## Import inputs

The remote default branch is `main` for all five repositories. Each remote
commit and root tree below matches the local Git objects. All five repositories
are public and available.

| Component | Source commit | Root tree |
|---|---|---|
| [Spec](https://github.com/stanimirivanov/kryvola-spec/tree/3974ee71992836103a7b8e66aec8b8c7f8ba15e1) | `3974ee71992836103a7b8e66aec8b8c7f8ba15e1` | `ee300c540082f563fa28e4c7a899a2e1d23d1faf` |
| [Engines](https://github.com/stanimirivanov/kryvola-engines/tree/e9b0d104c22dc944e7c3e03b8afb0f2ca41e670c) | `e9b0d104c22dc944e7c3e03b8afb0f2ca41e670c` | `ae811642d6421e7ef7af887860a50acf936b4d7e` |
| [Fabric](https://github.com/stanimirivanov/kryvola-fabric/tree/5b68fcc7457654d58febb41b3100f41753be5751) | `5b68fcc7457654d58febb41b3100f41753be5751` | `9dbe0d721f0e72741fc13053fcbebd17ae53c63b` |
| [ML](https://github.com/stanimirivanov/kryvola-ml/tree/c630ef173072d48836dace2f68ec50717ae15d30) | `c630ef173072d48836dace2f68ec50717ae15d30` | `dd54df28cf7a6fb5c7e086d53fb83d1de1447d53` |
| [Platform](https://github.com/stanimirivanov/kryvola-platform/tree/cf7a6979c8be008bf46a9bab9f37a4f529e3ba1c) | `cf7a6979c8be008bf46a9bab9f37a4f529e3ba1c` | `9dc40678166712fb4277f136c5adb4401ee392ff` |

Use the listed commits as the import subjects. If any selection changes before
import, record the new commit and tree ID explicitly and review the delta.
Preserve the original source ancestry when landing the import PR.

## M1 evidence and published inputs

[Spec issue #85](https://github.com/stanimirivanov/kryvola-spec/issues/85) and
[Spec PR #86](https://github.com/stanimirivanov/kryvola-spec/pull/86) were the
only open issue and PR across the five repositories at capture.
The PR remains open.
Its exact commit, `cc13315c9a012d501f11002be3cbb542642c706e`, contains the
[closeout](https://github.com/stanimirivanov/kryvola-spec/blob/cc13315c9a012d501f11002be3cbb542642c706e/docs/m1-closeout.md)
and [archive inventory](https://github.com/stanimirivanov/kryvola-spec/blob/cc13315c9a012d501f11002be3cbb542642c706e/docs/m1-closeout/record.json).
Keep this evidence reference reachable separately from the Spec main import.
The archive SHA-256 is `936e00e2c79eb7a0637a9b07b0327bcbd46615106113b5ea0eabe8cd31ce25bf`.
The archive and each of its 34 members matched the inventory.

The retained evidence comes from
[Platform main run 44379263979, attempt 2](https://github.com/stanimirivanov/kryvola-platform/actions/runs/44379263979/attempts/2).
The closeout records 13 successful jobs, the 16 recovery cases, the 10
disclosure cases, and the admitted M1 development envelope. The monorepo
composition will generate its own qualification reports.

| Published subject | Manifest SHA-256 |
|---|---|
| [Engines M1](https://github.com/stanimirivanov/kryvola-engines/releases/download/m1-e9b0d104c22dc944e7c3e03b8afb0f2ca41e670c/manifest.json) | `1b1d661cadb74bd503f866cf6a081dc82c5afc327dbe0663c80bb2217ce63b42` |
| [Fabric M1](https://github.com/stanimirivanov/kryvola-fabric/releases/download/m1-5b68fcc7457654d58febb41b3100f41753be5751/manifest.json) | `9a90f875211379bbce840520a905f11db7e0d28f3361ad946ebed6b7b8c7c7a5` |
| [ML experimental](https://github.com/stanimirivanov/kryvola-ml/releases/download/experimental-c630ef173072d48836dace2f68ec50717ae15d30/manifest.json) | `ca3d225044adfc9e413bd36cf1c346a4480c93c951a7abde6c664379bc42c2a2` |

The [M1 lock](https://github.com/stanimirivanov/kryvola-platform/blob/cf7a6979c8be008bf46a9bab9f37a4f529e3ba1c/config/m1.lock.json)
retains the remaining byte identities, publisher pins and external tool and
service inputs. The three manifest digests above matched the GitHub release
asset metadata. The accepted envelope is asynchronous local development at
concurrency one with owner custody and confidentiality-only assurance.
Production and profile activation remain disabled.

## Verification to carry forward

| Component | Local entry point | Hosted coverage |
|---|---|---|
| Spec | `pnpm install --frozen-lockfile`, `pnpm check:fast`, `pnpm check` | [Schema, canonical, native](https://github.com/stanimirivanov/kryvola-spec/blob/3974ee71992836103a7b8e66aec8b8c7f8ba15e1/.github/workflows/ci.yml) |
| Engines | `uv sync --locked`, `uv run --locked python tools/verify.py fast` | [Foundation, owner, TFHE, native packaging/reproduction and three SP1 stages](https://github.com/stanimirivanov/kryvola-engines/blob/e9b0d104c22dc944e7c3e03b8afb0f2ca41e670c/.github/workflows/ci.yml) |
| Fabric | `uv sync --locked --extra conformance`, `uv run --locked --extra conformance python tools/verify.py fast` | [Full gates with Temporal, release tools and SPIRE setup](https://github.com/stanimirivanov/kryvola-fabric/blob/5b68fcc7457654d58febb41b3100f41753be5751/.github/workflows/ci.yml) |
| ML | `uv sync --locked`, `uv run --locked python tools/verify.py fast` | [Full checks and installed wheel](https://github.com/stanimirivanov/kryvola-ml/blob/c630ef173072d48836dace2f68ec50717ae15d30/.github/workflows/ci.yml) |
| Platform | `uv sync --locked`, `uv run --locked python tools/verify.py fast` | [Foundation and M1 startup, inference, isolation, recovery, disclosure and envelope](https://github.com/stanimirivanov/kryvola-platform/blob/cf7a6979c8be008bf46a9bab9f37a4f529e3ba1c/.github/workflows/integration.yml) |

The legacy development toolchains pin Node 24.18.0 / pnpm 12.5.1,
uv 0.12.5 and Rust 1.98.1 in the relevant workflows. Fabric's installed roles
use different Python versions for workflow and Ray. Keep those role locks and
the native build environments when adding the common setup command.

## Friction measurements

| Historical change | Coordination | Successful PR workflow elapsed |
|---|---|---|
| [Spec #58](https://github.com/stanimirivanov/kryvola-spec/pull/58), docs-only M0 closeout | One PR, three Markdown files | [5m 55s](https://github.com/stanimirivanov/kryvola-spec/actions/runs/41234644118). Its native job ran for 5m 52s. |
| [ML #18](https://github.com/stanimirivanov/kryvola-ml/pull/18), SDK lifecycle | One PR, SDK code, docs and tests | [17s](https://github.com/stanimirivanov/kryvola-ml/actions/runs/43018771889) |
| [Engines #48](https://github.com/stanimirivanov/kryvola-engines/pull/48), M1-PR18 | Seven PRs across Spec, Fabric and Engines. First PR opened to final merge took **10h 50m 13s**. | **1h 29m 27s** summed across one successful run per PR. This includes [30m 01s](https://github.com/stanimirivanov/kryvola-engines/actions/runs/42509759360) in Engines. |

M1-PR18 prerequisite runs were
[Spec reads](https://github.com/stanimirivanov/kryvola-spec/actions/runs/42462066139),
[Fabric reads](https://github.com/stanimirivanov/kryvola-fabric/actions/runs/42478605566),
[Spec receipts](https://github.com/stanimirivanov/kryvola-spec/actions/runs/42485394330),
[Fabric receipts](https://github.com/stanimirivanov/kryvola-fabric/actions/runs/42489244688),
[Spec grants](https://github.com/stanimirivanov/kryvola-spec/actions/runs/42491343204)
and [Fabric grants](https://github.com/stanimirivanov/kryvola-fabric/actions/runs/42505463761).
Elapsed time uses workflow start through its last recorded update. Summed
successful runs exclude failed runs, review time and manual gaps. Lead time
includes those gaps and cannot show how much active development work they took.

One local warm-cache sample passed for each of Spec `pnpm check:fast`
(0.87s on the closeout branch) and ML
`uvx --from uv==0.12.5 uv run --locked python tools/verify.py fast`
(1.20s on main, including an editable package rebuild). The host's default uv
0.13.7 was rejected by the ML version pin. The pinned invocation required no
lock changes. These are exploratory timings, with no known common cache state
for the historical hosted runs and no repeated cold local timing yet.

[Requalification](https://github.com/stanimirivanov/kryvola/issues/9) should
repeat the three change classes and report cold setup separately from warm
checks, queue wait and execution time. For the cross-component sample, count
required PRs, intermediate releases/downloads, hand-edited pins and manual
commands as well as elapsed time. The fixture and checks must exercise the
changed contract from installed packages through one real encrypted request.

## Issue order

- [#1 Capture the baseline](https://github.com/stanimirivanov/kryvola/issues/1)
- [#2 Import all five trees](https://github.com/stanimirivanov/kryvola/issues/2)
- [#3 Add root setup and checks](https://github.com/stanimirivanov/kryvola/issues/3)
- [#4 Generate contracts once](https://github.com/stanimirivanov/kryvola/issues/4)
- [#5 Build Fabric and ML together](https://github.com/stanimirivanov/kryvola/issues/5)
- [#6 Assemble a local candidate](https://github.com/stanimirivanov/kryvola/issues/6)
- [#7 Run the packaged M1 stack locally](https://github.com/stanimirivanov/kryvola/issues/7)
- [#8 Select and parallelize checks](https://github.com/stanimirivanov/kryvola/issues/8)
- [#9 Requalify the monorepo stack](https://github.com/stanimirivanov/kryvola/issues/9)
- [#10 Qualify one coordinated release path](https://github.com/stanimirivanov/kryvola/issues/10)
- [#11 Switch development and tracking](https://github.com/stanimirivanov/kryvola/issues/11)

The [language pilots](https://github.com/stanimirivanov/kryvola/milestone/2)
are post-cutover options. They are outside the M02 critical path.
