# P2 integration conflicts

> Historical integration record. For the December 4 remediation and its current verification, see [the v2 handoff](P2_REMAINING_EXTERNAL_BLOCKERS.md).

| Conflict | Decision and release condition |
| --- | --- |
| Existing V2 SBOM/VEX records overlap with P2 | Preserve V2's report and finding VEX contracts, including historical data. P2 captures scan-specific provenance and approvals in its private schema. A reviewed canonical-record migration is still needed to converge the contracts without regenerating or changing existing reports. |
| Existing attack-path page overlaps with P2 graph | Existing view displays V2's project-level potential paths. The P2 view adds scoped dependency topology and evidence for graph navigation. Current project exposure flags remain declarations. |
| Core Supabase migrations are absent | V2 additive migrations plus disposable fixtures establish local behavior. Deployment requires a verified copy of the deployed schema and compatible account, project and scan ownership keys. |
| Organization scope is present only for integration records | Existing membership and deletion logic continue to govern integrations. A project-to-organization contract and organization-scoped regression need the responsible owners. |
| Reachability and authorized review producers | P2 consumes supported completed artifacts and scoped review metadata. Endpoint inventory, sandbox execution and active validation are outside the delivered integration. |
| Contract documentation named in the request | Dedicated source files named `P2_REQUIREMENTS_TRACEABILITY.md` and `P2_DEPENDENCY_CONTRACTS.md` were absent from the measured source tree. Existing Phase 0 contracts, historical matrices and the current acceptance matrix supply the available traceability. |
