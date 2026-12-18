# Organization mapping status

**Authoritative project-to-organization mapping remains external.** The native V2 integration store owns organizations and membership for integration actions. Its organization ID is not an authoritative owner mapping for core `public.projects`, `public.scans` and `public.findings`, which remain owner-scoped. `sf_p2.graph_snapshots.organization_id` is nullable. P2 does not populate it from authenticated organization membership, user input or unapproved defaults.

Existing real Auth/PostgreSQL tests confirm that an organization membership or integration key does not grant another owner's P2 project access. Phase 2 retained this boundary and added same-owner wrong-project and unrelated-user graph tests. Supported access is through the recorded project owner. Organization delegated access and cross-org transfer are unverified capabilities rather than permitted paths.

P4 must provide a versioned and server-verifiable project and scan binding including authoritative org ID, cross-org ownership/transfer rules, membership and revocation semantics, and service-role privileges. P2 and the database owner then map existing evidence by trusted parent keys, decide backfill for ambiguous historical rows, add scoped role tests and verify the deployed ledger and policies. [External requirements](PHASE_2_EXTERNAL_BLOCKERS.md)
