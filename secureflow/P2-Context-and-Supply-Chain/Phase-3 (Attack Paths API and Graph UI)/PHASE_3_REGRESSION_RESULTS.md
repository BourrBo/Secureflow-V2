# Phase 3 regression results

| Check                                         |          Phase 2 intake |                 Phase 3 |
| --------------------------------------------- | ----------------------: | ----------------------: |
| Combined passing cases                        |                     432 |                     446 |
| Inherited Windows failures / configured skips |                   3 / 2 |                   3 / 2 |
| Original test IDs                             |                 180/180 |                 180/180 |
| Original P2 test IDs                          |                 152/152 |                 152/152 |
| Phase 0 / Phase 1 / Phase 2                   |            30 / 49 / 17 |            30 / 49 / 17 |
| Phase 3 cases                                 |                       4 |                      18 |
| Frontend full ESLint                          | 156 errors, 28 warnings | 156 errors, 28 warnings |

The same POSIX subprocess hook, execute-mode check and Windows symlink case failed. The configured POSIX memory and large APK cases remained skipped. Ruff, scoped ESLint and Prettier, TypeScript, both production builds and authenticated browser modes are recorded in the linked receipts. The fresh extraction receipt records the targeted Phase 3 run.

[Before](PHASE_3_EVIDENCE/before-combined.log) · [After](PHASE_3_EVIDENCE/after-combined.log) · [Historical case reconciliation](PHASE_3_EVIDENCE/reconciliation.json) · [Builds](PHASE_3_EVIDENCE/frontend-builds.exit) · [Browser modes](PHASE_3_EVIDENCE/after-browser-exits.log)
