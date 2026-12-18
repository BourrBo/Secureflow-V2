# Tenant and project isolation

A migrated local Auth/PostgreSQL fixture exercised an authorized owner, an unrelated authenticated user, an unauthenticated request, a same-owner wrong project, an incorrect digest and an unsupported write method. The test confirmed the route stayed disabled until enabled, scoped denials preceded feed loading, and a synthetic foreign provenance row was withheld from the owner response. The test also verified that raw credential marker, owner identifiers and file paths were absent from responses. After deletion of the synthetic owned SBOM, the same authenticated request returned 404 even while an expired policy was configured. The result preserves subject identity through the regular authenticated Phase 1 SBOM route.

The unchanged evidence lifecycle tests exercise publisher authorization, held evidence and deletion. The P2-001 disposable PostgreSQL replay includes direct client read/write isolation. These runs cover the existing owner-based contract. Organization membership, revocation, authoritative tenant mapping and release isolation still require P4 acceptance.

[Regression reconciliation](PHASE_6_EVIDENCE/reconciliation.json) · [P2-001 replay](PHASE_6_EVIDENCE/phase2-recovery-replay.log)
