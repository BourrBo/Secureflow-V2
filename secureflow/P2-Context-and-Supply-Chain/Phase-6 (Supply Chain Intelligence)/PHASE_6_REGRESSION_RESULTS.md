# Regression results

| Check                      | Phase 5 baseline |      Phase 6 |
| -------------------------- | ---------------: | -----------: |
| Combined passing cases     |              490 |          599 |
| Inherited Windows failures |                3 |            3 |
| Configured skips           |                2 |            2 |
| Original backend IDs       |          180/180 |      180/180 |
| Original P2 IDs            |          152/152 |      152/152 |
| Phase 0 / 1 / 2            |     30 / 49 / 17 | 30 / 49 / 17 |
| Phase 3 / 4 / 5            |     18 / 90 / 30 | 18 / 90 / 30 |
| Phase 6                    |                9 |          118 |

Windows failures are the POSIX `preexec_fn` assertion, a Windows executable permission assertion and Windows symlink privilege. Configured skips are the inherited large binary fixtures. The full frontend lint report retains 156 errors and 28 warnings. Ruff lint and format, scoped ESLint and Prettier and TypeScript passed. Both default-disabled and enabled frontend builds passed.

The Phase 5 public comparison replay retained 400 evaluations and reproduced the four stored outputs byte for byte. P2-001 passed all six recovery checks under disposable PostgreSQL. The exact T01 fixture, 25,611 Maven differential comparisons and 42 boundary cases passed.

[Exact ID reconciliation](PHASE_6_EVIDENCE/reconciliation.json) · [P2-001 replay](PHASE_6_EVIDENCE/phase2-recovery-replay.log) · [Browser checks](PHASE_6_API_AND_UI_VERIFICATION.md)

## v9 feed-validity verification

The unchanged ninth-audit test suite passed after correcting exact issue and expiry comparisons and carrying expiry precision through the signals response. Source approval, 503 behavior for unusable-only inputs and partial coverage beside an eligible sibling were exercised on the disposable Auth stack. [Exact cases and cumulative evidence](../../../docs/P2-Ninth-Audit-Remediation/P2_FULL_REGRESSION_RESULTS.md)
