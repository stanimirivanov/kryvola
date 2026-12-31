# Same-checkout contract adoption

Run `cargo run --locked -p xtask -- contracts` to compare all eight
consumer directories and print the ordered SHA-256 inventory. Run
`./kryvola contracts` to restore missing or changed consumer copies.
It checks all inputs and rejects unlisted files before staging. Each
replacement is atomic. If interrupted, rerun and verify the inventory.

The product treats the approved 0.1.0-preview.10 OpenAPI, protobuf,
generated and native files as frozen data. The compatibility check accepts
only the exact linted versions, including M0 files, status routes and lint
configuration. It rejects even additive edits. To revise a public contract,
review compatibility, run the Spec reference generators and lint gates,
then update the reviewed digests and projections together. Internal Rust
calls do not need a new external projection.

The Rust generator runs without Node, Effect, Redocly or Docker. During
parity the separate Spec checks still regenerate and lint the reference.
Legacy package builders retain the read-only Python verifier for isolated
snapshots. Its identity output stays unchanged.

This decision replaces separate consumer-pin updates for monorepo
development. [ADR 0003](https://github.com/stanimirivanov/kryvola-spec/blob/3974ee71992836103a7b8e66aec8b8c7f8ba15e1/docs/adr/0003-release-governance.md)
and the original release pins remain evidence for the original releases.
Replay those releases at their original source revisions. The historical
release workflows under the component directories do not publish from
the monorepo. The new coordinated release path will bind its own source,
contract and native manifest digests.

The stage rejects generated files absent from their manifest, modified bytes,
native bindings from a different Spec input, and unlisted consumer files.
The component checks require the staged outputs even when invoked
independently. Package paths and permitted implementation dependency
directions still apply, including the owner-only crypto boundary.
