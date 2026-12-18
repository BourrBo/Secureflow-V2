# Maven reference verification

## Comparator results

| Corpus | Checks | Disagreements |
| --- | ---: | ---: |
| Exact third-audit comparison on v3 | 666 | 9 |
| Exact third-audit comparison on v4 | 666 | 0 |
| Expanded curated v4 corpus, including the original pairs | 2,701 | 0 |
| Seeded separator and qualifier pairs | 8,192 | 0 |

The expanded corpus checks numeric components and widths, trailing-zero normalization, long numeric tokens, qualifier aliases and case, dot/hyphen grouping, digit transitions, prerelease and service-pack ordering, and equivalent versions. The ordinary pytest run compares against the frozen Apache answer receipt. The live differential harness uses the official Maven 3.9.11 JAR and checks its SHA-256 before execution. Java is used by the oracle only. [Live oracle output](P2_THIRD_AUDIT_EVIDENCE/maven-expanded-oracle.log) · [Oracle harness](P2_THIRD_AUDIT_EVIDENCE/verify-maven-oracle.py) · [Apache reference](https://maven.apache.org/ref/3.9.11/maven-artifact/apidocs/org/apache/maven/artifact/versioning/ComparableVersion.html)

## Advisory matching

| Corpus | Correct matches | Correct exclusions | Unsupported or incomplete | Incorrect matches | Missed matches |
| --- | ---: | ---: | ---: | ---: | ---: |
| Exact audit fixture and expanded Maven OSV boundaries | 13 | 13 | 0 | 0 | 0 |
| Separate uncertainty cases | 0 | 0 | 3 | 0 | 0 |
| Preserved 44-case native corpus | 21 | 19 | 4 | 0 | 0 |

The Maven cases include the exact audit reproducer, inclusive introduced and last-affected boundaries, exclusive fixed and finite limits, alternative and unbounded limits, an unsorted disjoint event list and a single release represented by equivalent version strings. Three separate cases verify qualified PURL rejection, malformed version disclosure and unassessed advisory-range disclosure. An additional compatibility test confirms that a v3 range comparison stays incomplete and explicit version evidence stays usable. [Phase 5 results](P2_THIRD_AUDIT_EVIDENCE/phase5.log) · [Preserved corpus](P2_THIRD_AUDIT_EVIDENCE/depsentry-native-reference.json)

The 18-release frozen comparison retained 75 shared, five Depsentry-only and ten Trivy-only pairs with 0 skipped native range records. The legacy profile skipped 223. The captured Symfony record remains a historical feed omission in the sample. [Native replay](P2_THIRD_AUDIT_EVIDENCE/depsentry-expanded-native.log) · [Historical replay](P2_THIRD_AUDIT_EVIDENCE/depsentry-expanded-historical.log)
