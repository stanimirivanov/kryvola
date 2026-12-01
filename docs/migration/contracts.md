# Same-checkout contract adoption

The monorepo uses the generated Spec outputs from its own checkout.
`./kryvola contracts` regenerates those outputs and stages them at the
component package paths. CI verifies the generator and checks the staged
bytes alongside the affected consumers. Adopt an additive contract and
its implementation in one PR.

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
