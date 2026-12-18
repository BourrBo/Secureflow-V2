# Ninth audit remediation

A9-01 affected N2.8 approved feed eligibility. The v8 reader discarded fractional precision before deciding when a pinned feed becomes effective or expires. The earlier revision cutoff preserved the issue timestamp tail in a later step. v9 evaluates both envelope bounds in the existing exact timestamp representation and carries both precise instants into the scoped API.

The unchanged ninth-audit suite reproduced 19 passes and four failures on sealed v8. The v9 working replay covers all 23 cases and 42 added timestamp and authorization checks. The detached application receipt records the final extracted-archive results. The ninth audit's historical verdict remains B with 12/13 mandatory local requirements accepted on v8.

The implementation scope is the common P2 feed reader and Phase 6 route/UI. Two existing Phase 4 consumers carry the precise expiry through their downstream receipt check. The original OSV/Depsentry parser, index and historical comparison logic remain preserved.

- [Root cause with exact fixtures](A9_01_ROOT_CAUSE_ANALYSIS.md)
- [Timestamp contract](P2_FEED_TIMESTAMP_PRECISION_CONTRACT.md)
- [Authenticated verification](P2_AUTHENTICATED_API_VERIFICATION.md)
- [Cumulative regression and evidence](P2_FULL_REGRESSION_RESULTS.md)
- [Local closure and owner gates](P2_FINAL_LOCAL_ACCEPTANCE_MATRIX.md)
