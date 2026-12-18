# Advisory and signal verification

The frozen Phase 5 replay reproduced the four stored output hashes for 100 package identities, 400 public evaluations and 82 OSV records. Depsentry produced TP 212, FP 1, TN 187 and FN 0. Trivy produced TP 198, FP 0, TN 188 and FN 14. Labelled agreement was 92.96%. Full returned-set agreement was 16.29%. These metrics are specific to the frozen input selection and do not estimate operational accuracy. Trivy stays the default and fallback.

The comparator and compatibility tests cover Maven, NuGet, RubyGems and Packagist. Exact T01, 25,611 upstream Maven comparisons and 42 differential boundary checks passed. The supported snapshot transition, incompatible schema, exact digest and expiry gates remain enforced.

A network-blocked Phase 6 replay reproduced all 108 synthetic labels and the archived CSV/JSON byte for byte. Approved local input tests distinguish authoritative MAL, conservative SPDX policy matches, declared maintenance and unconfirmed spelling or recommendation signals. Fresh Phase 7 tests preserve eligible advisories beside a post-issue or malformed observation. Real-world Phase 6 precision and recall remain unmeasured.

[Corpus hashes](PHASE_7_EVIDENCE/corpus-hashes.log) · [Maven evidence](PHASE_7_EVIDENCE/maven-differential.log)
