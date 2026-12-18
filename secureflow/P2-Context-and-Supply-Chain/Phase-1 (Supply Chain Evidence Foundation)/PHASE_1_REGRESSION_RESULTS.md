# Phase 1 regression results

The fresh baseline reproduced Phase 0's 385 combined passes, three inherited Windows failures and two configured skips. The final post-change run used sequential isolated database verification.

| Check                                             |        Phase 0 baseline |               Phase 1 |
| ------------------------------------------------- | ----------------------: | --------------------: |
| Combined passes                                   |                     385 |                   420 |
| Inherited Windows failures / configured skips     |                   3 / 2 |                 3 / 2 |
| Original case roster                              |                 180/180 |               180/180 |
| Original P2 roster                                |                 152/152 |               152/152 |
| Phase 0                                           |                   30/30 |                 30/30 |
| Phase 1                                           |                   14/14 |                 49/49 |
| All current P2 phase cases                        |                 161/161 |               196/196 |
| P2 Ruff lint and format                           |                    Pass |                  Pass |
| Frontend ESLint                                   | 156 errors, 28 warnings | Same inherited counts |
| TypeScript, both builds and both local Auth modes |                    Pass |                  Pass |

The unchanged failures concern a POSIX child hook, Unix execute bits and Windows symlink privileges. The default skips concern POSIX memory enforcement and the opt-in large APK. The regression evidence includes the public attributed repeat image scan, SBOM/VEX histories, publisher controls, evidence holds, graph isolation and Depsentry checks. A preliminary registry probe invoked database initialization while another audit run had a synthetic scan in progress. It marked that test scan failed. The probe was corrected to use the prepared schema and the complete authoritative suite was rerun sequentially.

[Fresh baseline](PHASE_1_EVIDENCE/before-combined.log) · [Final comparison](PHASE_1_EVIDENCE/final-combined.log) · [Test reconciliation](PHASE_1_EVIDENCE/reconciliation.json) · [Browser modes](PHASE_1_EVIDENCE/browser-exits.log) · [Frontend outcome](PHASE_1_EVIDENCE/frontend.exit)
