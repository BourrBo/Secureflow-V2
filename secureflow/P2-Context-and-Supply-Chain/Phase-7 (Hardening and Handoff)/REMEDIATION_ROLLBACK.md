# P2 remediation migration and rollback guide

These checks target the disposable local Supabase project `secureflow-p2-closure` on Auth port `54421` and PostgreSQL port `54422`. The original developer stack uses ports `54321` and `54322`. `closure-schema.ps1` checks both closure endpoints and the named Docker container binding before issuing SQL. The Phase 0 provisional schema is an executable test baseline.

## Preflight

1. Start the disposable stack using its own Supabase work directory. Set `$closureWorkDir` and `$localSupabaseCli` to its work directory and the local CLI executable.
2. Independently verify that `public.scans` has a unique or primary constraint on `(user_id, project_id, id)` with compatible column types. Verify that project and account lifecycle operations ultimately delete the correct scope. The original deployed schema is still required for an integration decision.
3. Check for existing orphaned SBOMs in a read-only session. Reconcile rows, retention obligations and archival using an approved procedure before applying the validating foreign key. The migration aborts if it finds an orphan.

```sql
SELECT count(*) AS unmatched_documents
FROM sf_p2.sbom_documents AS d
WHERE NOT EXISTS (
    SELECT 1 FROM public.scans AS s
    WHERE (s.user_id, s.project_id, s.id) = (d.user_id, d.project_id, d.scan_id)
);
```

## Apply and verify

On a fresh disposable stack, run `base` and then `upgrade` once. For the previously migrated stack run the following from this phase folder.

```powershell
./closure-schema.ps1 -WorkDir $closureWorkDir -SupabaseCli $localSupabaseCli -Mode remediate
./closure-schema.ps1 -WorkDir $closureWorkDir -SupabaseCli $localSupabaseCli -Mode check
```

This applies Phase 1 migrations `003_evidence_lifecycle`, `004_vex_publication`, and `005_scan_coverage`, then Phase 2 migration `003_application_root`. Each migration commits separately. If a file fails, inspect the error and PostgreSQL migration state before proceeding with the remaining files. Use the role fixture and the [test report](REMEDIATION_TESTS.md) to verify the application outcome.

An approved evidence retention hold uses the private `sf_p2.evidence_holds` table and records an authorization reference. The existing project and workspace delete APIs return HTTP 409 while the hold exists. The operator who controls retention must review and record a disposition before releasing any hold. Regular client roles have no table grants. An approved CSAF publication is a separate private record. Clearing publisher configuration disables export while keeping stored approval history.

## Roll back and reapply

1. Quiesce the disposable API and workers that write P2 data when validating rollback. Check approved retention records and publication rows first. The held-evidence and VEX publication down scripts refuse to drop populated authoritative tables. Arrange an authorized archival and disposition if applicable.
2. Run `closure-schema.ps1` with `-Mode rollback-remediation`. The sequence removes derived snapshots containing application-root nodes, removes capture-state records, then removes the publication and hold schema as allowed by their guards. Immutable SBOM documents are retained. Regenerate derived snapshots from the appropriate extractor after rollback or reapplication. Save any required capture history before downgrading.
3. Restore the prior compatible application build and feed configuration through the established deployment mechanism. Reapply using `-Mode remediate`, rerun `-Mode check`, then exercise the authenticated API and scoped deletion/publication tests. None of these commands targets the original local or deployed database.

The evidence feed returns to its default unavailable state if both its file setting and SHA setting are removed. Deprecating a file alone produces an unavailable feed. Depsentry snapshots remain immutable and an operator can select the previous reviewed snapshot if a refresh is rejected. This may restore a historical advisory view, so review the snapshot date and withdrawals before treating its output as current.
