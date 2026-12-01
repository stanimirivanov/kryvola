# Same-checkout package development

Platform's development conformance environment uses a pinned uv lock with
Fabric as a local build input. uv builds and installs that package in the
Platform environment. Its modules are resolved from site-packages. ML and
Fabric keep their separate wheel identities.
Fabric's uv cache keys cover package sources and staged contract files so
editing an input refreshes the installed wheel.

Run `./kryvola setup fabric ml platform` and `./kryvola check fabric ml platform`.
Use `./kryvola wheels` to build and check both wheels against the staged
contract outputs in isolated imports. The hosted checks also verify that
Platform imports its locally built Fabric installation.

Replay the original published compatibility gates from the original
[Platform source and lock](baseline.md#m1-evidence-and-published-inputs).
Those gates still require their exact signed artifact and installed byte
checks. The local development wheel is a different subject. The packaged
monorepo M1 stack and its qualification will get new evidence.
