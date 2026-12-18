# Phase 4 regression results

| Check                                         |          Phase 3 intake |                 Phase 4 |
| --------------------------------------------- | ----------------------: | ----------------------: |
| Combined passing tests                        |                     446 |                     477 |
| Inherited Windows failures / configured skips |                   3 / 2 |                   3 / 2 |
| Original / original P2 IDs                    |               180 / 152 |               180 / 152 |
| Phase 0 / 1 / 2 / 3                           |       30 / 49 / 17 / 18 |       30 / 49 / 17 / 18 |
| Phase 4 cases                                 |                      59 |                      90 |
| Full frontend lint                            | 156 errors, 28 warnings | 156 errors, 28 warnings |

The inherited cases are the same POSIX child-process hook, Windows execution permission and symlink privilege failures, with the same POSIX memory and large APK skips. Original security finding regressions, T01 Maven, P2-001 recovery and both authenticated modes were replayed. Fresh-extraction targeted results are in the checkpoint verification receipt. [Before](PHASE_4_EVIDENCE/before-combined.log) · [After](PHASE_4_EVIDENCE/after-combined.log) · [Outcomes](PHASE_4_EVIDENCE/reconciliation.json)
