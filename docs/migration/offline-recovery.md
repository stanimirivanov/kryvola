# Offline registry recovery rehearsal

Use only disposable, disjoint, service-owned local roots with mode 0700,
stable ancestors and the registry and artifact store in the same root.
Stop admission and the daemon, drain or fence workers, finish input
reconciliation and cleanup, then keep all writers stopped through inspection.
Retain the original root. Owner credentials and recovery material stay in
owner custody.

1. Acquire `Authority::quiesce` on the independently trusted current root.
   It takes the store lock, requires exclusive SQLite access, checkpoints
   the WAL and checks integrity, foreign keys and storage binding. The
   authority record is the exact digest of the locked registry, including
   cancellations and revocations. Hold it throughout validation.
2. Run `Authority::backup` into an empty private archive. The registry
   enumerates input and finalized output manifests, including pins and
   duplicate executions sharing bytes. Copy each unique file once and
   reverify both sides. Retain the returned digest and counts privately.
3. Exercise `db::recovery::restore` into another empty private directory.
   Compare the registry against the current authority before opening it.
   Recheck every copied artifact and rebind the input root only in the
   verified copy. Ordinary opens reject the archive and incomplete copies
   marked `.offline`. Leave failed destinations isolated. Never clear a
   marker by hand.
4. Inspect the verified copy offline. Discard in-memory grants on restart.
   Keep the copy disconnected from clients and workers. Resume only the
   original authority. A successful rehearsal grants no right to activate
   a second writer or to reuse a copy after the original advances.

If the current registry is lost, its freshness is uncertain, or a later write
has changed the digest, refuse restoration. An archive cannot establish its
own authority. This deliberately conservative path supports offline rehearsal
with a surviving authoritative ledger. It provides no automatic failover,
production cutover or power-loss qualification.

Run `cargo test --locked -p kryvola-daemon --lib release::recovery` on a
supported local filesystem. Tests use disposable roots and fixture keys.
