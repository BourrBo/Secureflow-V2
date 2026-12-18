# Phase 0 rollback guide

The filesystem-based checkpoint was created before changes to the integrated application. Its identity and available path are recorded in [recovery-checkpoint.txt](PHASE_0_EVIDENCE/recovery-checkpoint.txt). Use the [changed file register](PHASE_0_CHANGED_FILES.csv) to distinguish pre-existing paths from additions. Earlier release ZIPs and audit evidence remain separate.

1. Verify the recovery digest and extract it into a separate disposable folder. Compare the actual working paths against the manifest before touching them.
2. Review current changes with the maintainer. If reverting Phase 0, restore only the listed modified files from the verified recovery copy. Archive the newly added Phase 0 files separately before any approved removal. Treat concurrent user edits as a merge decision.
3. Recheck the application defaults, scanner pins and original case roster. The prior v4 archive is an independently accepted runtime reference. It excludes the 27 workspace-only historical receipts.
4. Keep all approved schema and lifecycle protections. Phase 0 has no database migration to roll back. If an application deployment later needs a schema recovery, use its own reviewed ledger and test the supported recovery separately.

The actual change register is generated from pre/post file hashes and omits its own final hash to avoid self-reference. The checkpoint sidecar provides its archive SHA-256.
