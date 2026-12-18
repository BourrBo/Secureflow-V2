# Snapshot upgrade procedure

1. Confirm the current snapshot's digest, issuance time, source ledger and scope. Keep the old bytes and receipt.
2. Obtain owner-reviewed OSV records with approved source, modification and withdrawal metadata. Resolve disputed records through the feed owner.
3. From the matching backend checkout, run `python -m p2.phase05.depsentry reviewed-input.json staged-snapshot.sqlite` to a new path. Repeat in the same SQLite runtime and confirm identical SHA-256.
4. Review skipped ranges, invalid advisory version records, package coverage and T01 boundaries before approval. A changed snapshot requires a new approval on its actual bytes.
5. Provision the verified path, digest and approved RFC 3339 issuance timestamp with the existing Depsentry configuration. If the digest, age or integrity check fails, leave Depsentry unavailable and retain the Trivy default flow.
6. Use a separately owner-approved rollout with scoped read smoke and an approved prior baseline for rollback. Older v3 bytes remain partial for Maven native ranges.

This verification used disposable inputs and no operational approval.
