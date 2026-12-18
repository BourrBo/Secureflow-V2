# Third-audit remediation regression evidence

## Backend and P2

| Check | Result |
| --- | --- |
| Complete applicable combined backend and P2 selection | 376 passed, 3 inherited Windows failures, 2 configured skips |
| All existing and new P2 phase tests | 152 passed, including the 142 v3 cases |
| Original roster | 180/180 passed |
| Original audit finding-linked tests | 19 linked tests passed across all 12 original findings |
| Phase 5 | 17 passed, including the exact auditor fixture and expanded Maven reference tests |
| PostgreSQL | Forward apply, direct privilege catalog, physical evidence removal, concurrent write/delete, holds and supported rollback/reapply passed |
| Publisher, scanner and graph | Expiry and withdrawal, native evidence restrictions, digest-pinned container repeat deduplication, graph admission and owner isolation passed |
| Targeted lint | Ruff passed for Phase 5 implementation and new tests |

The Windows failures remain the POSIX subprocess hook expectation, execute permission assertion and symlink privilege requirement. The configured skips are POSIX resource-limit enforcement and the opt-in large APK fixture. The third audit verified the same default outcomes against the untouched baseline extraction. [Combined results](P2_THIRD_AUDIT_EVIDENCE/combined.log) · [Phase 5](P2_THIRD_AUDIT_EVIDENCE/phase5.log) · [Reconciliation](P2_THIRD_AUDIT_EVIDENCE/regression-summary.json) · [Migrations](P2_THIRD_AUDIT_EVIDENCE/migration-drill.log) · [Direct privileges](P2_THIRD_AUDIT_EVIDENCE/authorization-catalog.log)

## Frontend and live Auth

TypeScript and both production builds passed. The authenticated enabled and disabled browser smoke checks passed against isolated API, Auth and database fixtures. Frontend lint reproduced the inherited 156 errors and 28 warnings. [Browser statuses](P2_THIRD_AUDIT_EVIDENCE/browser-exits.log) · [Default build](P2_THIRD_AUDIT_EVIDENCE/frontend-build-default.log) · [Enabled build](P2_THIRD_AUDIT_EVIDENCE/frontend-build-enabled.log) · [Lint](P2_THIRD_AUDIT_EVIDENCE/frontend-lint.log)

## Environment

The six existing endpoint probes returned HTTP 200 before and after remediation. The replay used a disposable Supabase fixture and a test copy of the application on separate ports. Original service container IDs were preserved. [Before](P2_THIRD_AUDIT_EVIDENCE/services-before.log) · [After](P2_THIRD_AUDIT_EVIDENCE/services-after.log)
