# Trivy scanner agreement

Both scanners evaluated the same 400-component CycloneDX inventory. Trivy 0.73.0 read its frozen vulnerability DB v2, updated December 2, 2026 at 19:16 UTC, with refresh and telemetry disabled. Depsentry used 82 chosen public OSV records representing the labeled advisories. Package PURLs and advisory aliases were normalized before joining. There were zero unmapped or outside-input Trivy results after normalization.

| Comparison set                | Shared | Depsentry only | Trivy only | Intersection / union |
| ----------------------------- | -----: | -------------: | ---------: | -------------------: |
| All normalized returned pairs |    216 |             20 |      1,090 |               16.29% |
| Independently labeled pairs   |    198 |             15 |          0 |               92.96% |

The full comparison is asymmetric because the frozen Trivy DB queried a broader collection. The 1,090 Trivy-only pairs are outside the selected OSV advisory IDs. Five other unlabeled Depsentry-only pairs remain unadjudicated. Fourteen labeled affected cases were absent in Trivy's result. Eight relate to reviewed records whose captured REST timestamps postdate the DB update, while six had an advisory hit on another release or package. Exact range or feed causes for those six are unverified.

One Packagist result is a disagreement between source inputs. The reviewed range excludes v4.3.1. The captured OSV record explicitly includes that version and leaves the interval open. Depsentry faithfully followed the selected bytes and recorded a source-relative false positive. Keep the row in the metrics and review the feed with its owner. [Per-pair comparison](PHASE_5_TRIVY_COMPARISON_RESULTS.csv) · [Labeled differences](PHASE_5_EVIDENCE/labelled-disagreements.csv) · [Reviewed affected range](https://github.com/advisories/GHSA-v7c9-gjc9-fv7g)
