# Code quality and dependencies

| Check                       | Phase 7 result                                                        |
| --------------------------- | --------------------------------------------------------------------- |
| Ruff 0.17.6 lint and format | All P2 Python modules, scripts and tests passed from the backend root |
| In-memory compilation       | All P2 application modules compiled                                   |
| Scoped ESLint and Prettier  | P2 TypeScript/TSX passed                                              |
| TypeScript                  | Whole frontend passed                                                 |
| Frontend builds             | Default-disabled and enabled passed                                   |
| Whole frontend lint         | 156 inherited errors and 28 warnings                                  |
| Whole backend Ruff          | 43 findings outside verified P2 scope                                 |

The two defensive fixes reused existing FastAPI, Pydantic and package URL facilities and add no runtime dependency. Existing lockfiles, package manifests, licensed dependency distribution boundaries and scanner pins are preserved. Confirm license and redistribution obligations for operational data and native scanner binaries with their owners. Verification uses pinned Trivy 0.73.0, Checkov 3.3.16 and Semgrep 1.176.1 parser or scanner evidence according to each test. The archive contains project dependency manifests and safe guidance.

[Backend checks](PHASE_7_EVIDENCE/backend-quality.exit) · [Frontend checks](PHASE_7_EVIDENCE/frontend-quality.exit)
