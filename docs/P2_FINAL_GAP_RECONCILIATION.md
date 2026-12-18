# SecureFlow V2 P2 final gap reconciliation

> Historical integration record. For the December 4 remediation and its current verification, see [the v2 handoff](P2_SECOND_AUDIT_REMEDIATION_REPORT.md).

**Status for the second independent technical audit.** The local verification is complete for the delivered defensive integration. Production approval still requires the external evidence listed below.

- The original 180 test IDs are all present and passing. The apparent gap came from comparing a combined source suite with the integrated phase-folder count. The current run has 362 passes, including 138 phase-folder tests, with the three baseline Windows failures and two original skips preserved.
- The reconciliation corrected the prior SQL test's escaped word-boundary assertion so it actually tests for lifecycle updates. It also retained the original parser, dedup and triage assertions.
- Both formats now share a scanner-input SHA-256. The native V2 SBOM writer verifies the scan, project and owner together. Document reads skip historical cross-scope rows without deleting them.
- Native CycloneDX VEX applies decisions to the exact unambiguous affected version. Unreviewed versions remain affected. The vulnerability-level state stays in triage if component decisions disagree or review coverage is incomplete. P2's immutable reviews, draft state, approval authority, original imports and hold lifecycle remain under their existing controls.
- Evidence retention and freshness were rechecked. An old observation cannot regain current reachability status by appearing in a fresh envelope. The migrated safeguards blocked rollback when synthetic holds or publications existed, and preserved the immutable BOM and review ID after a permitted rollback and reapply.
- The default-disabled rollout is retained. The authenticated graph smoke passed with both flags enabled and with both disabled. The disabled route renders a status without making P2 requests, and V2's Attack paths view remains available.
- The actual organization store has no authoritative relationship to core project or scan ownership. Real Supabase and PostgreSQL checks covered two organizations, viewer membership and both legacy and organization API keys. Project evidence remains scoped to its recorded user owner.

**Open decisions.** Native V2 1.7 exports and P2's immutable, approved evidence have different consumers and identifiers. An integrator and data owner must decide versioning and backfill semantics before merging those stores. Verified production schema, authoritative organization project ownership, trusted live evidence, private registry proof, publisher authorization, hosted CI and the independent audit remain open. Active vulnerability reproduction and sandbox execution are outside the delivered scope.

- [Exact test reconciliation](P2_TEST_RECONCILIATION.md)
- [Eight-phase feature parity](P2_FEATURE_PARITY_MATRIX.md)
- [Fourteen roadmap gates](P2_ACCEPTANCE_MATRIX.md)
- [Twelve audit remediations](P2_REMEDIATION_PRESERVATION.md)
- [Activation and verification](P2_ACTIVATION_GUIDE.md)
- [External blockers and owners](P2_EXTERNAL_BLOCKERS.md)
