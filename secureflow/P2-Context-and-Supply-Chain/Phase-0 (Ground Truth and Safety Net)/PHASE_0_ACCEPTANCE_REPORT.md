# Phase 0 acceptance

**Independently implementable Phase 0 work is complete.** The accepted local scope is P2-0 ground truth and safety net plus the P2-owned portion of U2.4. Findings assigned to other phases or owners remain open to those queues. Controlled integration remains F, full roadmap acceptance 0/14, production clearance 0/6.

| Gate                          | Result                                                                                                                                                                                                                             |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Working baseline and recovery | Pass. All 575 existing v4 members matched the initial working bytes. Recovery checkpoint and pre-change proposal recorded.                                                                                                         |
| Cross-audit reconciliation    | Pass. 26 rows with source and ownership. Later-phase findings remain registered.                                                                                                                                                   |
| Pins and characterization     | Pass. 17 characterization cases, exact scanner pins, and current expected fields/coverage.                                                                                                                                         |
| Phase 0 contract checks       | Pass. 12 model/fixture parity and boundary cases, dedicated TypeScript project, and isolated Auth/SQL.                                                                                                                             |
| P2 code quality               | Ruff check and LF formatting pass for owned Python. Updated P2 contracts and Phase 0 material verified with lockfile Prettier. Shared diagnostics and preserved historical evidence remain visible.                                |
| Regression                    | 385 combined passes, 3 inherited Windows failures and 2 configured skips. All 180 original IDs and all original 152 P2 IDs preserved. Both authenticated modes passed.                                                             |
| Schema/operations             | Local PostgreSQL path verified. Deployed schema, original app listener recovery configuration and hosted CI remain external.                                                                                                       |
| Application/package integrity | No shared modules, feature flag defaults, schema migrations or earlier archive bytes changed. Mechanical runtime edits preserve the Python AST. Checkpoint is cumulative and has a separate fresh-extraction verification receipt. |

See the [external dependency queue](PHASE_0_EXTERNAL_BLOCKERS.md) for exact Phase 1 prerequisites. Proceed only after explicit approval.
