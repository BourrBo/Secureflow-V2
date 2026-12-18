# SecureFlow V2 Person 2 integration

> Historical integration record. For the December 4 remediation and its current verification, see [the v2 handoff](P2_SECOND_AUDIT_REMEDIATION_REPORT.md).

V2 includes all eight existing P2 phase folders and the defensive integration for supply-chain evidence, scoped review and CSAF publication, PostgreSQL graph storage and UI, passive reachability and completed receipt intake, offline Depsentry and attributed signals. The integration uses V2's project and scan ownership, scanner runs, risk and KEV state, and authenticated dashboard.

**Reconciled verification.** All 180 source pytest IDs ran and passed. The combined suite recorded 362 passes, the same three Windows failures, and the same two skips as the untouched V2 baseline. All 138 P2 phase-folder tests passed. Both high-severity remediation boundaries and the remaining ten audit rows were exercised. Production build, typecheck, authenticated enabled and disabled browser smoke, PostgreSQL migration and recovery, public digest testing, and scoped graph load passed.

**Changes since the prior archive.** V2 and P2 now expose the same scanner-input fingerprint. Native SBOM storage and lookup enforce scan ownership. Native VEX confines decisions to affected versions with reviewed matches. Scoped evidence freshness and disabled-route behavior are enforced. The original files and older audit evidence remain traceable in the receipts and phase folders.

**Release status.** P2 defaults to disabled. The package is prepared for independent technical review. Production acceptance remains open for deployed schema confirmation, authoritative organization mapping, the canonical SBOM/VEX data model, live evidence providers, private registries, publishing authority and hosted CI.

- [Final gap reconciliation](P2_FINAL_GAP_RECONCILIATION.md)
- [Compatibility](P2_INTEGRATION_COMPATIBILITY.md)
- [Acceptance matrix](P2_ACCEPTANCE_MATRIX.md)
- [Test results](P2_INTEGRATION_TEST_RESULTS.md)
- [Audit remediation](P2_REMEDIATION_PRESERVATION.md)
- [Database migration guide](P2_DATABASE_MIGRATION_GUIDE.md)
- [Changed files](P2_INTEGRATION_FILES.csv)
