# Code quality and reproducibility

| Check                                             | Before                                    | After                                                          |
| ------------------------------------------------- | ----------------------------------------- | -------------------------------------------------------------- |
| Backend Ruff check                                | 43 errors                                 | 43 errors, inherited/shared                                    |
| Backend Ruff format                               | 107 files would reformat                  | 94 would reformat, outside the P2 runtime scope                |
| P2 Python Ruff check                              | Pass                                      | Pass                                                           |
| P2 Python Ruff format with explicit LF            | 26 files would reformat                   | 122 applicable files passed                                    |
| Frontend ESLint                                   | 156 errors and 28 warnings                | 156 errors and 28 warnings                                     |
| Full Prettier                                     | 63 flagged paths                          | See [post-change output](PHASE_0_EVIDENCE/after-prettier.log)  |
| Updated P2 TypeScript, fixtures and docs Prettier | Original values preserved in the baseline | See [scoped check](PHASE_0_EVIDENCE/phase0-prettier-check.log) |
| TypeScript and builds                             | Pass                                      | Pass, both flags built                                         |

P2-only `requirements-quality.txt` pins the tested **Ruff 0.17.6**. Use the existing backend Ruff rule configuration and the lockfile's Prettier executable. The mechanical P2 Python formatting pass was independently compared using Python ASTs. All 26 mechanical differences were equivalent before separately adding the two Phase 0 test-file changes. Shared runtime files, integrations code, configured lint settings and existing evidence receipts were excluded from formatting.

Run from `backend` with the pinned Ruff on PATH.

```powershell
$phaseTree = '../secureflow/P2-Context-and-Supply-Chain'
$phase0 = "$phaseTree/Phase-0 (Ground Truth and Safety Net)"
python -m pip install -r "$phase0/requirements-quality.txt"
ruff check p2 $phaseTree
ruff format --check --config 'format.line-ending="lf"' p2 $phaseTree
```

**Proposals for the integrator.** Review pinning shared `backend/requirements-test.txt` to the validated tool and enforcing the same release in hosted CI. Triage the inherited 43 Ruff and 184 ESLint diagnostics with actual file owners. Approve shared line-ending and formatting policy separately. The full commands ran against inherited/shared files and recorded existing failures. No shared rules or CI steps were changed.
