# Local development candidate

On x86_64 GNU/Linux use a clean, trusted checkout with the pinned Rust
toolchain and locked crates cached. From the repository root, for a daemon
that runs as UID 1000, run

```
cargo build --frozen -p xtask
target/debug/xtask package target/local-install 1000
```

Choose a **new** destination on the same filesystem under a trusted parent.
The command checks the role graphs and contract projections, builds each
binary separately, then prints the SHA-256 of the installed manifest. Keep
that pin and the trusted xtask executable separately from the candidate.

On a compatible offline host mount the candidate read-only, preserving
file modes, and run the independent verifier before starting any roles.

```
/trusted/xtask verify-installed /candidate "$PIN"
```

Keep the installation immutable through execution. Grant each role only
its own subtree. The owner subtree includes its SDK client. The worker
subtree is the image for the supplied systemd template. The host provides
the service manager, runtime mounts, identities, private state and owner
credential store separately. Verification checks the installed inventory
and contents against the external pin. It does not authenticate the builder
or authorize production, distribution or a service rollout.

## Installed isolation qualification

The hosted worker job verifies the test-only probe inventory against its
pin, then starts the installed daemon on a disposable registry. A numeric
worker account and an owner outside the configured tenant exercise status
and cancellation. The SDK sees UNAVAILABLE before grant issuance. Require
the daemon's PermissionDenied observation for the expected peer role, an
unchanged SQLite data version and operation snapshot, and a successful
owner cancellation and status read. The fixture has no pending work.
Only the probe build reports error classes. No handles or keys are logged.

The separate systemd fixture compares the staged worker and UID file with
the verified inventory. The listener checks the kernel peer identity and
service cgroup. The worker checks inherited descriptors, root inventory,
mounts, capabilities, resource limits and unavailable IP sockets before
its greeting. The host checks both IP families without sending traffic.
The synthetic worker account used on the control socket is separate from
the dynamic systemd identity. This local result grants no cluster assurance.
