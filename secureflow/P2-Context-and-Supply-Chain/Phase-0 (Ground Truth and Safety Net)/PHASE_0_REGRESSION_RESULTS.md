# Before and after regression results

Runs used complete applicable `backend/tests` and the eight phase directories in isolated application copies with Supabase Auth, PostgREST and PostgreSQL. Trivy used its pinned 0.73.0 executable, a frozen cache and the digest-pinned public fixture. No production credentials or hosted CI were used.

| Selection                  |                     v4 audit |                    Fresh pre-change |                                        Fresh post-change |
| -------------------------- | ---------------------------: | ----------------------------------: | -------------------------------------------------------: |
| Combined passes            |                          376 |                                 376 |                                                      385 |
| Inherited failures         |                            3 |                                   3 |                                                        3 |
| Configured skips           |                            2 |                                   2 |                                                        2 |
| Original IDs               |                      180/180 |                             180/180 |                                                  180/180 |
| Existing P2 phase IDs      |                      152/152 |                             152/152 |                                                  152/152 |
| All current P2 phase IDs   |                      152/152 |                             152/152 |                                                  161/161 |
| Phase 0                    |                        21/21 |                               21/21 |                                                    30/30 |
| Linked prior finding cases |                        19/19 |                               19/19 |                                                    19/19 |
| Frontend                   | TypeScript and builds passed | TypeScript and default build passed | TypeScript, both builds and both Auth smoke modes passed |
| Frontend lint              |      156 errors, 28 warnings |             156 errors, 28 warnings |                                  156 errors, 28 warnings |

Individual result reconciliation matched all 381 pre-change outcomes exactly to the fourth audit, and matched every one of those IDs after the change. All nine new cases passed. The three failures involve Windows behavior for a POSIX pre-exec hook, Unix file execute bits and symlink privilege. The skips involve POSIX memory limit and opt-in large APK. The earlier fourth audit separately recorded the large APK opt-in pass. No new backend or frontend regressions were identified in these checks.

Fresh Phase 0 replay from the checkpoint and archive integrity are recorded in the verification receipt alongside the ZIP. [Pre-change log](PHASE_0_EVIDENCE/before-combined.log) · [Post-change log](PHASE_0_EVIDENCE/after-combined.log) · [Case outcomes](PHASE_0_EVIDENCE/phase0-test-reconciliation.json)
