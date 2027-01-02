# Requalify the packaged M1 stack

On the supported local Linux Docker host, use `./kryvola setup` from the root.
From `platform/`, run:

```sh
uv run --locked --extra conformance python -m tools.m1_qualify
```

The command builds or verifies the current clean checkout candidate and runs
two owner-to-owner requests, the 16 recovery cases, the 10 disclosure cases,
and the local Docker and Kind isolation fixtures. It uses the checked-in
release-state oracle from the same verified Spec manifest. The inputs come
from installed packages assembled in this checkout.

Use `--suite NAME` to retry an individual suite from its own fresh fixture.
The report index appears only after every required suite has a validated
report for the same candidate. Evidence is written under
`platform/build/m1-qualification/<source>/` and binds the test source, role
manifest digests, Engine OCI configuration, and policy inputs. A failed suite
may leave a progress report for diagnosis.

The qualified scope is asynchronous local development with
`CONFIDENTIALITY_ONLY` assurance, using the existing CPU TFHE profile and frozen
reference. Distribution is denied and production stays disabled. Historical
evidence remains tied to the original harness and published subjects in the
[baseline](baseline.md#m1-evidence-and-published-inputs).

## Frozen M01.5 reference

Use the [case index](../../tests/m15_cases.json) for comparisons with the
pre-consolidation checkout at `c19a62d952d4de22c8a8570c6f00437115451568`.
Case IDs stay fixed when the implementation changes. Keep later observations
separate. Run `python3 -m unittest discover -s tests -p test_m15_cases.py`
to check the pinned index offline.

The [full checkout run](https://github.com/stanimirivanov/kryvola/actions/runs/52870735939/attempts/2)
passed all 24 jobs, including the 22 selected gates. The first attempt failed
when Ray cleanup remained incomplete through three reconciliation calls at
fence 2. The full retry passed on the same commit. Treat this as an observed
intermittent failure. Preserve both the bounded retry limit and the requirement
for positive cleanup evidence.

The [installed qualification run](https://github.com/stanimirivanov/kryvola/actions/runs/52870717302)
provides the five report digests and candidate identity. The project retains
only public hashes and outcomes here. Hosted artifacts expire. A hash can
identify an original report but cannot reconstruct it.

- `trace` numbers are one-based positions in the original attempts and release
  trace arrays. Compare ordered outcomes, including rejected transitions.
- `signed`, `canonical` and `negative` identify the original canonical fixtures.
  Negative cases are numbered from one within each version. The operation
  identity and disclosure fixtures are canonical, without a signed envelope.
- `failure` names public RuntimeError and Engine error classes. Schema membership
  does not imply a live injection of every error.
- `gate` hashes identify the Actions check-report archives. Input paths are
  relative to `spec/generated` and policy paths are relative to `platform`.
- Recovery and disclosure IDs use the harness case names. Compare terminal
  outcomes and disclosure counts. Both isolation fixtures require successful
  positive controls alongside the observed denials.

File hashes cover exact bytes. Individual case hashes cover the original JSON
value encoded with Python `json.dumps` using sorted keys, compact separators
and ASCII escaping, without a trailing newline. Isolation uses the entire
report hash and failure classes use the corresponding schema hash.

### Single-host Rust qualification

The [worker workflow](../../.github/workflows/worker.yml) builds the
additive status probe separately. It then installs the ordinary local
package and calls `target/debug/xtask qualify target/m15-qualified` on
the disposable host. The original M1 workflow remains available for replay.

This is a fresh run only. The runner checks installed files and staged
worker inputs before collecting evidence and after each suite. The daemon
fixture opts into `KRYVOLA_LOCAL_DENIAL_AUDIT=1` for role and error class
diagnostics on stderr. Ordinary local launches stay quiet. Status, isolation,
worker execution, owner reconnect and the serial pair use installed roles.
The 16 recovery and ten disclosure cases are same-source fault fixtures
using the daemon test binary. They do not inject faults into installed
production processes.

The index binds the clean source, installation, test inputs, policy,
workflow run and attempt to each segment and pins the M0 and envelope
reports. Use the job summary digest to identify the index. The artifact
contains only public metadata and hashes. An interrupted run requires a
fresh destination. Neither an archived report nor the development or
probe manifest can supply missing segments. Production and distribution
remain disabled.
