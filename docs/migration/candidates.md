# Same-checkout local candidate

On the supported Linux x86-64 Docker host, use `./kryvola setup` followed by
`./kryvola candidate` from a clean committed checkout. This runs the pinned
native and role package builders with no Kryvola release downloads.

The command verifies all subjects before returning
`platform/build/m1-candidates/<source>/candidate.json` and its SHA-256.
The inventory binds the monorepo source and tree, generated contracts,
toolchain inputs, each component manifest, and the actual local Engine image
configuration digest. A later invocation rechecks the same candidate bytes
and local image. Different or dirty sources require another candidate.
Docker locates the Engine through a source-specific local tag. Verification
reads the image archive to check the configuration digest. The local builder
retains Cargo's working directories so Cargo can reuse valid compilation
outputs. The independent clean reproduction and publication paths retain
their isolated build directories.

This is a local development artifact with distribution denied and production
disabled. Keep its native bytes within the local build environment. The
published-asset verifier continues to require the original signed evidence.

## Run encrypted inference locally

Run `./kryvola dev infer` from the clean checkout. It builds or verifies the
candidate for the current revision, starts the existing isolated Compose roles,
and runs one real owner-to-owner encrypted request against the frozen reference.
Use `./kryvola dev infer --warm` to run a second request on the same service
processes and verify that the durable execution and disclosure evidence differs.
Each invocation tears down its fixture and prints evidence bound to the exact
candidate manifest. The local mode uses the packaged wheels and local Engine
image, with no downloads from Kryvola Releases.

For historical startup replay, use `uv run --locked python -m tools.m1 install`
and `uv run --locked python -m tools.m1 ci` from `platform/`. Those commands use
the published locks, signatures, and image pins.
