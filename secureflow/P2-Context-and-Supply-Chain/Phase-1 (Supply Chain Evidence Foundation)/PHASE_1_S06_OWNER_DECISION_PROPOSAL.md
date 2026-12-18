# S06 owner decision proposal

**S06 remains partially resolved.** Native CycloneDX is a mutable scan-scoped projection with native finding VEX history. P2 keeps digest-keyed documents, exact versioned reviews, imported original bytes and a distinct review-specific publisher lifecycle. One Trivy input can produce both. A common input hash correlates capture. It does not establish agreement or shared review authority. Direct native client mutation restrictions, scoped read/write boundaries, protected evidence and publication controls passed.

## Alternatives for the owners

| Option                                                    | Benefits and migration implications                                                                                                                                                              |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Govern coexistence                                        | Keep both stores while publishing explicit consumer and export authority, conflict and companion-state contract. Requires fixed precedence and visibility at each consumer.                      |
| Canonical native review with P2 projections               | Preserve native consumer continuity. Requires mapping native finding reviews to exact versions and secure preservation of P2 originals, publication and held evidence before changing consumers. |
| Canonical P2 review with native compatibility projections | Reuse exact content/version and grant lifecycle. Requires a versioned compatibility layer for native consumers, exact mapping of finding history and safe rollback.                              |

Native and P2 evidence data owners choose the authority and conflict precedence. The V2 integrator approves consumer contract and cutover. Database, retention and publisher owners approve references, identity mapping, issued records, backfill and rollback. Any option needs an explicit mapping across user/tenant, project, live scan, finding, exact product/version, advisory, digest, review and issuance. An overlap, missing companion or partial write should be visible. Preserve original bytes, native and P2 history, hold protections and published material throughout.

**Acceptance evidence:** dry-run mapping with unmatched and conflicting rows, historical and partial-write cases, exact publication and provenance tests, tenant and authorization checks, retention/cascade/hold verification, backup recovery and signed owner approvals. Review this package as a proposal. [Current security checks](PHASE_1_SECURITY_REGRESSION_REPORT.md)
