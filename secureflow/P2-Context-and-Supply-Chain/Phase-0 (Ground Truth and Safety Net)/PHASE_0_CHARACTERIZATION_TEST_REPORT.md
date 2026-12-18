# Characterization test report

The original cases continue to verify scanner parser behavior, scoped V2 `insert_findings`, stable normalized fingerprints and preservation of canonical state, owner and notes during a repeat. The stable finding identifier fixture retains the project boundary and tolerates a supported rescanned file/version change.

Seven new cases exercise two malformed-JSON runner results, both parser metadata defaults, complete versus partial PURL inventory and the capture-failure state. The failure test substitutes scanner/database dependencies and verifies that a failed capture does not save a complete P2 evidence document. This is benign fixture-based defensive verification. A parser exception by itself makes no claim about a remote system.

| Selection                   |    Before |     After |
| --------------------------- | --------: | --------: |
| Characterization            | 10 passed | 17 passed |
| Phase 0 versioned contracts | 10 passed | 12 passed |
| Phase 0 real local Auth/SQL |  1 passed |  1 passed |
| Entire Phase 0              | 21 passed | 30 passed |

The shared Finding model, fingerprint computation and scanner runner implementations match the starting bytes. The T01 patch remains behaviorally identical. [Regression reconciliation](PHASE_0_REGRESSION_RESULTS.md)
