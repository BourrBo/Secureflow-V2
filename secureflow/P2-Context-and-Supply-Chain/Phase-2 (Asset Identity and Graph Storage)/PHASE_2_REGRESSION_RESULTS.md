# Phase 2 regression results

The Phase 1 intake and final combined audit ran sequentially against isolated PostgreSQL and local Auth. The recovery rehearsal used separate synthetic source/clone databases, with no shared scan-state initialization in the combined suite.

| Check                                                                            |                  Intake |                 After |
| -------------------------------------------------------------------------------- | ----------------------: | --------------------: |
| Combined passes                                                                  |                     420 |                   432 |
| Inherited Windows failures / configured skips                                    |                   3 / 2 |                 3 / 2 |
| Original test roster                                                             |                 180/180 |               180/180 |
| Original P2 roster                                                               |                 152/152 |               152/152 |
| Phase 0                                                                          |                   30/30 |                 30/30 |
| Phase 1                                                                          |                   49/49 |                 49/49 |
| Phase 2                                                                          |                     5/5 |                 17/17 |
| Current P2 phase tests                                                           |                 196/196 |               208/208 |
| P2 Ruff lint and formatting                                                      |       Passed in Phase 1 |                Passed |
| Scoped Prettier, TypeScript, both production builds and both authenticated modes |        Prior acceptance |                Passed |
| Full frontend ESLint                                                             | 156 errors, 28 warnings | Same inherited counts |

The inherited failures are the POSIX subprocess hook, Unix execute-mode assumption and Windows symlink privilege. The configured skips are POSIX resource-limit enforcement and the opt-in large APK. All 12 new Phase 2 cases passed. Historical findings and T01 Maven regressions passed. Fresh extraction is verified in the separate checkpoint receipt.

[Before](PHASE_2_EVIDENCE/before-combined.log) · [After](PHASE_2_EVIDENCE/after-combined.log) · [Reconciled cases](PHASE_2_EVIDENCE/reconciliation.json) · [Frontend and browser](PHASE_2_EVIDENCE/frontend.exit)
