# Digest validation report

| Input or failure                                                                                  | Strict P2 helper observed behavior                                                   |
| ------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| Valid explicit SHA-256                                                                            | Normalized immutable reference, resolver bypassed                                    |
| Valid explicit tag, implicit latest or registry port                                              | Approved resolver receives canonical tag request                                     |
| Wrong length, non-hex SHA-256, unsupported algorithm, missing repository/digest or invalid syntax | 422 before resolver or scanner                                                       |
| Missing result, wrong repository or malformed resolution                                          | 503, no mutable scan in the strict flow                                              |
| Provider authentication failure                                                                   | 503 with a generic message. Synthetic upstream error text stays out of the response. |
| Scanner reports a mutable tag, foreign repo, different digest or missing information              | 502, no verified attribution                                                         |
| Scanner failures                                                                                  | Generic 502, no upstream/scanner exception text                                      |

All 35 added cases passed. This includes scoped provenance and preservation of the scanner adapter's environment argument without putting it into evidence. The original route-level malformed digest 500 was reproduced with a stub scanner. That shared route remains unwired to the strict helper. [Before replay](PHASE_1_EVIDENCE/baseline-reproduction.log) · [Regression comparison](PHASE_1_REGRESSION_RESULTS.md)
