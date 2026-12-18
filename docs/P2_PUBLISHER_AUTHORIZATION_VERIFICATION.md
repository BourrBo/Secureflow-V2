# Publisher authorization verification

The application accepts a versioned action only when the session owns the live project and scan, the publisher identity is configured, and a matching PostgreSQL grant is effective. The grant is specific to owner, project, scan, BOM digest, VEX review, publisher name and HTTPS namespace. The configured identity alone confers no authority.

The private Phase 1 migration 007 stores grants with a maximum 30-day window. A database operator acting under the publisher's approved process provisions and revokes grants. The application exposes no owner-facing grant-creation endpoint. A grant may be revoked once. Scope, window and authority reference are immutable after issuance. The insert trigger checks the exact row and locks it before reading database time. A concurrent revocation that commits first denies the publication. A successful issuance records its stable approval timestamp, grant ID and source digest. The same review can be published only once.

Clients receive distinct evidence states.

| Output | Meaning |
| --- | --- |
| P2 OpenVEX | Scoped draft review with the source attribution retained in P2. |
| Current P2 CSAF | Exact configured publisher, a recorded approved issuance and no withdrawal. Grant expiry or revocation governs new issuance. Existing approval is addressed through publication withdrawal. |
| P2 CSAF history | Owner-only envelope carrying the previous attributed document and withdrawal timestamp. This is available after namespace rotation or withdrawal. Pre-migration approvals remain available here. |
| Native CycloneDX VEX | Finding-level owner review. The payload and response state identify native review authority. |

Independent source audit A02 reproduced the original distinction between ordinary ownership and publication approval. The new real Auth and PostgreSQL cases cover no grant, wrong review, wrong user, expired grant, future grant, revoked grant, exact grant, repeat publication, rotated identity, current export withdrawal and retained historical bytes. Authority remains separate from project ownership. Current org membership cannot confer P2 access, and organization-wide publication remains gated on the approved P4 ownership map. The test verifies service role and client differences within the disposable deployment. [Verification evidence](P2_SECOND_AUDIT_TEST_EVIDENCE.md)

The production publisher owner still needs to authorize the issuing role, retention and withdrawal operations. Schema provisioning does not require enabling P2 by default. [Migration and rollback](P2_MIGRATION_AND_ROLLBACK_GUIDE.md)
