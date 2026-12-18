# Unsupported and incomplete coverage

| State                    | Interpretation                                                                                                                                           |
| ------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| affected                 | At least one matching advisory. Other inputs may remain incomplete.                                                                                      |
| not_affected_in_snapshot | An eligible known package was checked against its recorded supported snapshot scope and no advisory matched the requested release.                       |
| unsupported              | No eligible supported package in supplied input.                                                                                                         |
| incomplete / partial     | Missing package advisory data, malformed concrete release, invalid advisory version list, unhandled range, older Maven ECOSYSTEM index or output limits. |
| untracked                | A historical schema provides no coverage metadata.                                                                                                       |
| HTTP 503                 | Approval missing, wrong digest, stale or malformed approved bytes.                                                                                       |

Coverage and invalid-version counters are independent of matches. A missing source package never receives supported negative coverage. Invalid explicit versions cannot manufacture a positive. Exposed snapshot-only outcomes cannot establish safety beyond the stated coverage. [Synthetic tests](test_phase5_coverage.py)
