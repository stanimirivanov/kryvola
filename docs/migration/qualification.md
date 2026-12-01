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
