# External decisions and services

| Owner                               | Evidence or approval still due                                                                                                                                                                      |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| P4 / platform                       | Authoritative organization mapping, membership/transfer/revocation and the least-privilege service role contract.                                                                                   |
| Integrator and deployed DBA         | Actual approved schema/export and migration ledger, backup window, isolated production-shaped rehearsal and deployment cutover plan. Recovery authorization here covered the synthetic target only. |
| Product/release owners              | Reviewed authoritative evidence/context sources and agreed graph scale, latency and concurrency acceptance. Phase 7 retains production-scale testing.                                               |
| Phase 1 shared-route owner          | Review of the pending strict digest plan wiring and authorized registry evidence.                                                                                                                   |
| Native/P2 data and publisher owners | Canonical S06 authority and any approved history migration.                                                                                                                                         |
| Hosted CI owner                     | Hosted protected checks and inherited lint debt decisions.                                                                                                                                          |
| Existing service operator           | Intended Auth and database configuration before attempting restoration of original 5173 and 8000 endpoints.                                                                                         |

Original 5173/8000 endpoints were unreachable at both checks. Their intended configuration and cause remain unknown. Existing Auth and Studio ports responded. Local test services used separate loopback addresses. [Before checks](PHASE_2_EVIDENCE/services-before.log) · [After checks](PHASE_2_EVIDENCE/services-after.log)

**Phase 3 entry gate:** explicit user approval, review of this Phase 2 checkpoint and recovery evidence, a named owner for the next graph/path shared changes and review of which unresolved tenancy, deployed-schema, Phase 1 and S06 constraints carry forward. Any work on real tenancy or graphs needs its own approved P4/database contract and target. Phase 3 has not started.
