# Security regression report

| Control                          | Fresh check                                                                                                                                                            |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Scan identity and evidence scope | Original finding IDs, repeat scan/project scope and exact-version evidence tests retained their passing IDs.                                                           |
| P2 and native role controls      | Local PostgreSQL authorization catalog and real Auth regressions. Client native evidence mutations denied.                                                             |
| Publisher controls               | Owner-only publication denied. Exact grant, wrong-review, expiry, revocation, rotation and historic withdrawal cases passed.                                           |
| Retention                        | Physical deletion, atomic holds, and competing writer/deletion safeguards exercised.                                                                                   |
| Migration recovery               | Local forward apply and a guarded migration recovery/reapply drill passed with 006 protections retained. Phase 1 adds no migrations.                                   |
| Digest preparation               | Unsupported references fail validation before lookup. Missing/mismatched pin and mismatched scanner output fail closed. Test transport errors returned sanitized text. |
| Secrets and environments         | No production DB or private registry credential used. Only test-owned containers were stopped. Existing service IDs matched after cleanup.                             |

[Role catalog](PHASE_1_EVIDENCE/authorization-catalog.log) · [Recovery drill](PHASE_1_EVIDENCE/migration-native-drill.log) · [Regression outcomes](PHASE_1_REGRESSION_RESULTS.md)
