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

## Sealed custody

Use a dedicated Linux owner account and a trusted local Secret Service.
See [owner custody](../../fabric/docs/owner-custody.md) for directory,
slot and provisioning requirements. The native CLI takes no interpreter
argument. For an absolute private directory and stable slot use

```text
kryvola-owner init ROOT SLOT
kryvola-owner check ROOT SLOT
kryvola-owner backup ROOT SLOT
kryvola-owner restore ROOT SLOT
```

Backup and restore read exactly 32 independent recovery bytes from a private
stdin pipe followed by EOF. Never supply these as flags or environment
variables. Copy only the sealed backup to a fresh destination with the
same slot and a newly provisioned wrapping key. Existing destinations
are never replaced. After a lost acknowledgment use check before retrying.
Approval and release state are outside the backup.

To test both directions against the reference wheel, set
`KRYVOLA_OWNER_TEST_PYTHON` to an absolute isolated interpreter with the
verified M1 owner wheel. From the checkout root run
`cargo test --locked -p kryvola-owner --test restore bidirectional_m1_restore -- --ignored`.
This uses disposable fixtures without touching the account keyring.

## Exact authorization

Use the same isolated owner account, signing entry and private slot files as
the Fabric agent. The native `approve ROOT SLOT` command reads compact,
sorted JSON on stdin with exactly three fields. Supply the complete
`operation`, the exact compiled `plan` object, and the intended `purpose`
(`COMPUTE` or `RELEASE`). The operation deadline must match approval expiry.
The owner checks its own pinned policy and consent, rebuilds the fixed graph,
signs locally and verifies the signature before returning the signed approval.
The request and signed response are bounded to 65,536 bytes.

Use `verify-approval ROOT SLOT` with that signed document on stdin.
`revoke-approval ROOT SLOT` persists a local tombstone for the current
approval. Revocation survives client changes. It does not erase any output.

## Local result opening

`open-result ROOT SLOT` uses two connected Unix streams. The owner-side
caller supplies the same-UID stream on stdin. Write the 64 lowercase hex
credential bytes followed by a ReadReleasedOutputRequest and half-close.
Only that stream receives the two result bytes. Connect stdout to the
trusted manifest authority. It receives the credential followed by the
canonical scope and returns one canonical manifest followed by EOF.
Each control document is bounded to 65,536 bytes.

Keep the reference private slot files including the ciphertext. Add
`SLOT.receipt` with the canonical PersistExecutionReceiptRequest. Pin the
authority's numeric `authority_uid` and an independent `engine` object in
the trusted open policy with signer, key_id, key_epoch, public_key_hex
and capability_profile_digest. Never copy trust settings from the response.
The release must select the exact signed receipt and output. A verified
signature authenticates a claim. Computation integrity remains UNPROVEN.
