# P2 remaining blockers

| Owner | Blocked tasks | Evidence required to clear the gate |
| --- | --- | --- |
| Integrator | P2-0, U2.1, U2.2, U2.4, N2.2 and Phase 7 | Authorized original schema and legacy-view reference where available, review of P2 migrations and shared integration, contract approval and a hosted run. The current ZIP has no approved Git operation. |
| Registry provider and approved credentials | U2.3 | Scoped sandbox registry credentials and an authoritative digest for each private provider path being claimed. The public digest reproduction and existing credential plumbing were exercised separately. |
| P1 | U2.1, N2.3, N2.4 and N2.5 | Canonical risk/KEV contract, ranking tie-breakers and P1 reachability consumption. P2 computes no replacement score. |
| P3 and approved evidence reviewers | N2.1, N2.3, N2.4, N2.5 | Typed endpoint inventory, authenticated coverage context and verified review records. Passive P2 adapters do not perform testing on endpoints. |
| Scanner and deployment inventory owners | N2.1, N2.4 and N2.5 | Authoritative IaC resource/configuration, Semgrep flow, deployment relationships and environment fields. |
| P4 and Integrator | N2.2, N2.4 and Phase 7 | Final organization tenancy and migration order, trusted sandbox artifact contract, verified source attribution, and production service isolation. |
| Approved evidence providers | N2.8 | Reviewed snapshots with provenance for spelling, AI-suggested package names and repository maintenance. Local policy and exact-version OSV data can already be consumed. |
| Release owner | N2.9 and Phase 7 | AI-BOM scope decision, production performance target and appropriate production-scale acceptance environment. |

Independent limitations include the small fixed advisory corpus, unknown ecosystem-native and Git range semantics, absent native scanner fields for several reachability statuses, and missing PURL history for earlier scans. See the [acceptance matrix](../P2_ACCEPTANCE_MATRIX.md) for task-specific effects.
