# Rust submission on the local development profile

This is a breaking replacement for the Python submission API. The old SDK
remains a reference until retirement. No Python callback, HTTP transport,
wheel, distribution or production deployment is required or enabled here.

1. Call `Encrypted::encrypt` with trusted absolute owner and store paths, a
   provisioned slot and two bytes. Only the owner codec restores the client
   key. Bind the evaluation key's `digest("blob/v1", bytes)` into the
   canonical key context and pin its `digest("key-context/v1", bytes)` in
   the operation. Key limits follow the daemon's 64 MiB cap.
2. Call `prepare` with the public model, key context and operation. This
   replaces Python planning with fixed FHE-Q1 and its consent declaration.
   Give the exact `approval_request()` bytes to `kryvola-owner approve ROOT SLOT`
   after independent owner policy review. Pass its response and the pinned
   signing public key to `authorize`. Only CONFIDENTIALITY_ONLY is supported.
3. Set `Client.socket` to the trusted control.sock path and `daemon_uid` to
   the dedicated service account. `submit` registers, finalizes both artifacts
   and admits. Retain the immutable submission in memory. Retry `submit` on
   ambiguous transport failure, or `resume` for admission alone after both
   uploads. Re-encrypting changes the approved plan. The returned tenant,
   operation ID and epoch identify pending work. They grant no disclosure.

OwnerUnavailable maps to an owner I/O error. SubmissionUnavailable maps to
Unavailable. Treat InvalidRequest (including a wrong approval), Forbidden and
IdempotencyConflict as rejection. PayloadTooLarge and QuotaExceeded require
addressing the limit first. Other daemon RuntimeCode values pass through.
A retry requires a still-valid approval. This API has no disk retry cache.

## Resume and open

Every command starts with `kryvola-sdk ACTION SOCKET DAEMON_UID TENANT OPERATION EPOCH`.
Use the returned handle and trusted service configuration. The optional
arguments after the epoch depend on the action.

- `status` distinguishes COMPUTE_SELECTED from RELEASED. `wait [MS]` returns
  WAIT_TIMEOUT on a local timeout. `cancel` returns the committed fence.
- `release PUBLIC_HEX DECISION_FILE` takes the separately signed owner RELEASE
  bundle on stdin. The daemon requires a private launcher release_seed matching
  release_public. Supply the independently pinned release_public as PUBLIC_HEX.
- `fetch PUBLIC_HEX CIPHERTEXT_FILE` takes the exact decision packet on stdin.
- `open PUBLIC_HEX OWNER_BINARY ROOT SLOT RESULT_FILE` takes the same packet,
  fetches again and asks the owner process to redeem a fresh manifest challenge.
  The private slot needs the approved plan, consent, key context, local key,
  release approval and policy, receipt, release and detached signature. Pin
  the daemon UID, release digest, release and engine identities and capability
  in the owner open policy. The packet alone cannot establish trust.

Use absolute owner paths and new files in a private directory. Only consume
files on successful exit. The CLI writes labels to stdout and creates output
files with mode 0600. The opened result is exactly two bytes.
