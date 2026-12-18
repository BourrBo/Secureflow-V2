# Regression results

## v8 eighth-audit remediation

The immediate historical independent verdict is 11/13 on v7. The v8 candidate contains the local corrections and execution evidence for A8-01 through A8-05. The ninth independent review is pending. [Current developer evidence](../../../docs/P2-Eighth-Audit-Remediation/P2_EIGHTH_AUDIT_REMEDIATION_REPORT.md)


## v7 developer remediation

The historical seventh independent result is 11/13 on v6. This v7 candidate addresses A7-01 through A7-05. Separate independent verification is pending. See the [v7 implementation, regression evidence and scope](../../../docs/P2-Seventh-Audit-Remediation/P2_FULL_REGRESSION_RESULTS.md).


| Measure                      | Phase 6 | Phase 7 |
| ---------------------------- | ------: | ------: |
| Combined passes              |     599 |     601 |
| Inherited failures           |       3 |       3 |
| Skips                        |       2 |       2 |
| Original backend IDs         | 180/180 | 180/180 |
| Original P2 IDs              | 152/152 | 152/152 |
| Historical security findings |   12/12 |   12/12 |
| Current Phase 0–7 cases      |     375 |     377 |

The two new P2 regressions passed and all 604 prior outcomes matched. The complete application suite used local Auth/PostgreSQL and pinned, local Trivy. Phase 7 additionally ran bounded graph workload, RLS migration checks, P2-001 recovery, route authorization, corpus parity, native comparators, both frontend builds and enabled/disabled authenticated browser. Expected benchmark responses include three held-lock conflicts and one over-cap request. No unexpected local benchmark responses remained. Fresh application extraction repeats the complete P2 suite; the detached receipt records the result.

Operational private registry, production publisher, deployed tenancy/recovery, hosted CI and production workloads are external. Missing historical original attack-path artifacts remain unexecuted comparison evidence.

[Exact ID reconciliation](PHASE_7_EVIDENCE/reconciliation.json) · [Failures and skips](PHASE_7_HISTORICAL_FAILURES_AND_SKIPS.md)

## v9 cumulative verification

The v8 independent verdict remains B with 12/13 accepted. The v9 developer replay includes all four A9-01 assertions, the original revision chronology, and the overlap reconciliation for the cumulative suites. The detached v9 receipt binds fresh extraction results to the exact application bytes. [v9 local decision and owner gates](../../../docs/P2-Ninth-Audit-Remediation/P2_FINAL_LOCAL_ACCEPTANCE_MATRIX.md)
