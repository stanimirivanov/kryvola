# Native owner codec

For local development on Linux, from the checkout root run

```sh
cargo install --locked --profile owner --path crates/owner --root target/owner-install
env -i PATH= target/owner-install/bin/kryvola-owner self-test
```

The self-test uses disposable in-memory inputs. It generates and checks a
sealed key, backs it up, restores under a fresh wrapping key and checks
the result. Only the success marker belongs in reports.

The private child accepts Fabric's one-shot pipe framing for init, check,
backup, restore and open-result. It requires procfs and uses the existing
Engines native library. Each invocation has a 60-second parent deadline.
The caller must validate release authorization before requesting opening.
This binary does not replace the deployed custody store or authorize release.
