# Migration and rollback guide

## Apply

1. Confirm the deployed schema and grants against the Phase 0 preflight and review parent keys for projects, scans and findings. Use a separately provisioned local PostgreSQL or Supabase instance for the full rehearsal.
2. On a clean disposable installation, apply the Phase 0 provisional core and auxiliary SQL and run the native lifecycle migration. Apply the eight historical phase migrations in the documented order. Start at the verified migration point on an already integrated installation.
3. Apply Phase 1 migration 006 for native evidence protections. Apply migration 007 for publisher grants, approval checks and withdrawal state. Both run in transactions and set a lock timeout. Retain the previous grants and role catalog in the migration record for review.
4. Re-run SQL invariants, real Auth, direct PostgREST read/write authorization, publisher lifecycle, hold and deletion, and both P2 flags. Apply only in an authorized environment. The supplied provisional data is for tests.

The application service role requires normal native evidence privileges and the necessary private P2 read/write operations. Give the publisher operator an explicitly approved private grant and withdrawal role. The application needs reader access to grants and insert access to the publications table. The insert trigger validates and locks the grant on behalf of the application. Client roles require none of those private mutations. The production role layout must be checked against the actual deployment catalog.

## History and rollback

- Keep Phase 1 migration 006 on an application rollback. Restoring client write grants would reopen the audit finding. Recover configured roles and any unrelated compatibility registrations through a safe-forward migration.
- Phase 1 migration 007 can roll back only once the database contains no publisher grants, lifecycle-backed approvals or withdrawals. Its guarded rollback refuses to discard those records. Obtain a reviewed archival and compatibility decision before retiring a populated lifecycle schema.
- Stop only the relevant authorized writers before the historical Phase 1/2 down sequence. Verify backup and protected-row counts before any file that removes derived graph or capture state. Existing deletion holds and publication rollback guards continue to apply.
- The Phase 7 closure-schema helper has explicit second-remediation and rollback-second-remediation modes. Existing remediation and recovery guides document the earlier eight migrations and are retained as historical references.

If a migration is unavailable, new final CSAF publication fails closed. Leave both P2 flags disabled for rollout until the deployment owner authorizes activation. [External blockers](P2_REMAINING_EXTERNAL_BLOCKERS.md)
