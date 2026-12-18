# External dependencies and phase queue

| Responsible owner                         | Dependency or approval                                                                                                                              |
| ----------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| V2 database owner and integrator          | Approved schema-only dump, actual constraints and grants, migration ledger and compatible native P2 storage boundaries.                             |
| V2 container/protected tooling owners     | Approve shared route changes for main digest resolution, validation and authorized registry proof. Approve any shared lockfile/CI/defaults changes. |
| Existing development operator             | Identify the intended Auth project, database and process configuration for 5173/8000 before restoring those original listeners.                     |
| P1                                        | Verify P1-001/P1-006 recovery and approve authoritative persisted scoring, KEV, explanations and freshness.                                         |
| P3                                        | Approve authoritative endpoint inventory, deployment identity and reviewed observations.                                                            |
| P4                                        | Authoritative organization mapping, approved runner and receipt contract, least-privilege production role and recovery plan.                        |
| Native/P2, publisher and retention owners | S06 authority and compatibility plus historic, held and published record treatment.                                                                 |
| Feed and release owners                   | Approved producers for typosquat, slopsquat and abandonment, operational advised data and new v4 snapshot digest where applicable.                  |
| Product and performance owners            | Original accepted V2 screenshots/fixtures, representative performance and review workload.                                                          |
| Hosted CI owner                           | Run required checks and agree treatment of shared/inherited diagnostics. Local runs cannot attest protected execution.                              |

| Phase                     | Queue                                                                                                                                                          |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1                         | CLA-04 main route digest flow, CLA-05 malformed digest validation, CLA-09 evidence policy boundary and CLA-22 public format/authority evidence                 |
| 2                         | CLA-01 graph recovery, CLA-10 organization consumption, CLA-25 bounded graph proof at approved workload                                                        |
| 3                         | CLA-13/14 retained persisted score/KEV controls, CLA-15 authoritative environment, CLA-16 original attack-path parity and CLA-24/25 product and graph evidence |
| 4                         | CLA-11 language support and trusted completed analysis producers                                                                                               |
| 5                         | CLA-12 comparison coverage and CLA-23 operator snapshot approval                                                                                               |
| 6                         | CLA-06/07/08 upstream reviewed producers                                                                                                                       |
| 7                         | CLA-09, 10, 18, 22, 24 and 25 release, authority and integration evidence                                                                                      |
| P1 team queue             | CLA-02 / CLA-03                                                                                                                                                |
| Phase 0 external boundary | CLA-17 deployed schema, CLA-18 hosted checks and shared portions of CLA-19/20/21                                                                               |

**Prerequisites for starting Phase 1:** explicit user approval, reviewed Phase 0 checkpoint and queue, a named shared container route owner, and an agreed isolated registry/digest validation plan. Keep real registry credentials and deployed migration or evidence policy changes gated by their owners. Phase 1 has not started.
