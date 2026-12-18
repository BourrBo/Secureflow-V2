# A6-01 Depsentry catalog isolation

The v5 case combined a 5,001-row NuGet package and a later exact-positive package. The latter matched alone, yet the combined result returned zero matches, one scanned input and an incomplete state. The same truncation flag represented local catalog loss and stopped the entire input loop. Its range catalog path shared that defect.

v6 continues independent lookups after package-local caps. The response reports per-package exact or range gaps and separate input, match and candidate-work limits. It retains confirmed results and leaves unevaluated scope explicit. Depsentry is a scoped read-only comparison. Existing project, scan, SBOM digest, finding fingerprints and Trivy persistence remain intact.

[Invariants](P2_ADVISORY_EVALUATION_INVARIANTS.md) · [Workloads](P2_RESOURCE_LIMIT_VERIFICATION.md)
