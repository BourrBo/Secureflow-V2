# Accuracy and coverage

Accuracy uses only the 400 independent public advisory-release labels. Positive means the labeled advisory, or a known alias, appears for that release. All 400 release inputs had the relevant selected OSV advisory row. None were unknown or unsupported in this deliberately eligible set. Other observed advisory pairs are excluded from the labeled accuracy calculation and are separately reported as agreement or unadjudicated differences.

| Ecosystem | Depsentry TP / FP / TN / FN | Trivy TP / FP / TN / FN |
| --------- | --------------------------- | ----------------------- |
| Maven     | 53 / 0 / 47 / 0             | 53 / 0 / 47 / 0         |
| NuGet     | 50 / 0 / 50 / 0             | 50 / 0 / 50 / 0         |
| RubyGems  | 58 / 0 / 42 / 0             | 54 / 0 / 42 / 4         |
| Packagist | 51 / 1 / 48 / 0             | 41 / 0 / 49 / 10        |
| All       | 212 / 1 / 187 / 0           | 198 / 0 / 188 / 14      |

Depsentry precision is 212/213 (99.53%) and recall is 212/212 (100%). Trivy precision is 198/198 (100%) and recall is 198/212 (93.40%) on the frozen baseline. Supported evaluation coverage is 400/400. Unknown and unsupported rates are each 0/400 in that data set. The 13 separate synthetic tests and 42 Maven boundary queries show coverage restrictions and are outside these denominators. These figures apply to this fixed selection and source pair. [Per-release results](PHASE_5_REFERENCE_CORPUS_RESULTS.csv) · [Machine-readable metrics](PHASE_5_EVIDENCE/phase5-corpus-metrics.json)
