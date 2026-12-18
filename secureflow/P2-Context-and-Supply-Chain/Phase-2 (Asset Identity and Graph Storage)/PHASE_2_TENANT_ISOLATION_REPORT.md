# Tenant and project isolation

| Actor or operation                       | Verified result                                                                                                                                                      |
| ---------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Recorded owner                           | Real local Auth could import authorized evidence, rebuild, read graph and access the eligible source. PostgreSQL authenticated owner SELECT found the restored rows. |
| Same owner, wrong project                | A rebuild using a scan ID and digest belonging to another project returned 404.                                                                                      |
| Unrelated session                        | Rebuild and evidence reads were denied by API scope. Direct authenticated PostgreSQL with the other user's subject saw zero rows.                                    |
| Organization members or integration keys | Existing cross-organization regressions passed. Organization membership and key alone do not grant P2 graph or evidence access.                                      |
| Direct client mutation                   | PostgreSQL rejected UPDATE under authenticated role after restore. Existing grants deny direct graph writes.                                                         |
| Deleted access                           | Synthetic scan deletion removed graph generations and graph rebuild could not recreate it without a live scoped source.                                              |
| Referential integrity                    | Foreign fixture asset edge rejected, and restore using absent source documents failed atomically.                                                                    |

The authorized member-sharing case requires the authoritative P4 connection to core ownership, which is unavailable. These tests validate DB and service scopes without relying on frontend filters. [Recovery role checks](PHASE_2_EVIDENCE/graph-recovery.log) · [Regression suite](PHASE_2_REGRESSION_RESULTS.md)
