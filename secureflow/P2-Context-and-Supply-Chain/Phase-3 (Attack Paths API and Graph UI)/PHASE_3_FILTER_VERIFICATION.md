# Filter verification

| Filter                      | Runtime source and handling                                                                                                                    |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Project                     | Existing owned project access and scoped storage. Switching projects clears scan focus, selection and upstream filter values.                  |
| Asset type                  | Canonical stored graph kind. Adjacent nodes outside the matched page are designated context.                                                   |
| Scanner                     | Stored parent scan type. Filtering happens before selecting the graph snapshot.                                                                |
| Severity                    | Same scan and engine's persisted findings, linked by the scanner BOM's exact product inventory.                                                |
| Reachability and assessment | Existing P2 assessment contract and exact finding links. UNKNOWN and NOT_SUPPORTED stay inconclusive.                                          |
| Evidence level              | Stored edge level. Customer evidence stays declared.                                                                                           |
| Environment                 | Digest-pinned, current observations in the deployment feed and exact graph scope. Missing or conflicting data disables the unavailable choice. |
| KEV                         | Explicit stored listed or not-listed state on the same linked finding when combined with finding filters. Unknown remains separate.            |

Graph and table use the same page results. Empty matches are distinct from blocked filters. Linked severity, scanner, evidence, asset type and KEV combinations and invalid query values passed. Environment scope and expiry are covered by the existing local Auth suite. [Live graph contract tests](test_phase3_graph_contract.py)
