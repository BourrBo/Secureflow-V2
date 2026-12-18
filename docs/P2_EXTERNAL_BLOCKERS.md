# P2 external blockers

> Historical integration record. For the December 4 remediation and its current verification, see [the v2 handoff](P2_REMAINING_EXTERNAL_BLOCKERS.md).

| Owner | Exact release dependency | Local result |
| --- | --- | --- |
| Integrator and data owners | Supply the deployed PostgreSQL schema and migration history, confirm the production role, and choose the authoritative SBOM/VEX record and migration policy. The 1.7 V2 export is keyed by scan and native VEX by finding. P2 is keyed by scope plus immutable digest and per-review approval. Convergence requires a decision on API versions, applicable review identity, historical backfill and preservation of held or published evidence. | Shared scanner-input fingerprints, scan-level scope validation, reviewed-version VEX projection and local reversible migration are in place. |
| P4 tenancy owner | Supply an authoritative association between V2 core projects/scans and organizations, with sharing, transfer and retention semantics. Organization registry credentials and membership live in the existing integration service. | Two real organizations and scoped API keys were exercised. Membership and API keys conveyed no cross-account P2 project access. Core scans and projects grant access only to their recorded owner. |
| Trusted evidence and release owners | Provide completed evidence producers for supported scanners, authoritative endpoint/deployment inventory, and approved live scope for verification. Active reproduction and sandbox execution are outside this delivery. | Passive controls, fixture and operator-provisioned receipt intake, and one-day underlying reachability freshness were exercised. |
| Publisher, policy and feed owners | Provision an approved VEX publishing authority and operational feed sources. Approve retention and license decision policy. | Scoped approval, exact-review evidence and local rollback guards passed. |
| Registry owner | Provide authorized private-registry credentials and prove real repository/digest behavior. | Public digest and provider fixture paths passed. |
| Release owner | Run hosted canaries, confirm agreed operating targets and review the integrated change in the second independent audit. | Reconciliation preserves all 180 original test IDs and records the Windows baseline findings. |

The optional N2.9 AI-BOM remains deferred.
