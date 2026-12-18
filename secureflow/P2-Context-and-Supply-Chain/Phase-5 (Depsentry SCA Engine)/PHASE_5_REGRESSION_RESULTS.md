# Phase 5 regression results

| Check                                         |                 Phase 4 |                 Phase 5 |
| --------------------------------------------- | ----------------------: | ----------------------: |
| Combined passing tests                        |                     477 |                     490 |
| Inherited Windows failures / configured skips |                   3 / 2 |                   3 / 2 |
| Original test IDs / original P2 IDs           |               180 / 152 |               180 / 152 |
| Phase 0 / 1 / 2 / 3 / 4                       |  30 / 49 / 17 / 18 / 90 |  30 / 49 / 17 / 18 / 90 |
| Phase 5 tests                                 |                      17 |                      30 |
| Full frontend lint                            | 156 errors, 28 warnings | 156 errors, 28 warnings |

The inherited cases concern the POSIX process hook, Windows executable flags and symlink privileges. The two skips are configured platform/large-file cases. Targeted tests, reference programs, historical Maven and snapshot transition checks ran independently from the combined suite. P2-001 and both authenticated browser modes replayed. [Before](PHASE_5_EVIDENCE/before-combined.log) · [After](PHASE_5_EVIDENCE/after-combined.log) · [Case ledger](PHASE_5_EVIDENCE/reconciliation.json)
