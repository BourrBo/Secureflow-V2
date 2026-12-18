# P2 integration rollback

> Historical integration record. For the December 4 remediation and its current verification, see [the v2 handoff](P2_MIGRATION_AND_ROLLBACK_GUIDE.md).

Disable both P2 flags and pause P2 writes before schema rollback. An application rollback can leave the private schema in place. Record and review the disposition of retention holds and published assessments before any down migration. Back up immutable evidence, originals, review and publication identifiers, capture coverage and policy grants.

Apply the Phase 2 application-root down migration first, then Phase 1 capture coverage, publication and evidence lifecycle down migrations. The application-root rollback removes derived snapshots containing that node kind. The capture rollback removes derived capture status. The publication and hold scripts stop when protected rows exist. Reapply in forward order, restore approved coverage records and rebuild evicted snapshots from the preserved BOMs.

Older Phase 2 live-scope and Phase 1 OpenVEX rollback remove controls or archived originals. Use those steps only in a reviewed schema recovery. Use a verified backup with its matched app version for a complete removal or downgrade. The legacy V2 report and finding tables remain owned by V2 migrations.

See [observed recovery outcomes](P2_INTEGRATION_TEST_RESULTS.md) and the original Phase 7 `REMEDIATION_ROLLBACK.md` for the prior isolated run.
