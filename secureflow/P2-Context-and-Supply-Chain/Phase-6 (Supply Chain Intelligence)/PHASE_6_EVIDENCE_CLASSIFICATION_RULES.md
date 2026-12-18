# Evidence classification

| Classification or state | API meaning                                                                                                                                                    |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Authoritative           | An approved MAL advisory matches this release, an approved reviewer confirms it, or an approved attributable maintenance source explicitly states abandonment. |
| Candidate               | Approved observations support triage and the relevant rule. Candidate status establishes neither intent nor malicious behavior.                                |
| Declared                | A legacy assertion or a current deprecation, mapped archive or unsupported-version declaration.                                                                |
| Policy match            | The versioned SPDX policy denies each declared alternative.                                                                                                    |
| Conflicting             | Equally current or independently approved source records disagree. The affected producer withholds the stronger claim.                                         |
| Stale                   | An input exceeded its permitted evidence age. It contributes to coverage, withholds a current claim and remains in the source revision.                        |
| Unknown or not assessed | Eligible evidence is incomplete, an approved publisher cannot establish a fact, or the source role for the package is absent.                                  |
| Unsupported             | Package identity or range evaluation is outside the implemented contract.                                                                                      |
| Withdrawn               | Newer approved evidence removes a prior claim. An explicit scoped reviewer withdrawal or rejection suppresses the signal for that category.                    |

An empty current projection is a report about eligible evidence for that SBOM. Consumers should consider response coverage and truncation. A source URL is attribution. The operator's signed-off file hash and source policy are the evidence trust boundary.
