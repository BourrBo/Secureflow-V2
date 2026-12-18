# Expanded Depsentry and Trivy validation

This is the historical comparison profile. The [v3 native replay](../../../docs/P2_DEPSENTRY_REFERENCE_CORPUS.md) retains its agreement counts, accepts the 223 formerly skipped range entries in these advisory inputs and adds independently labeled release-boundary cases.

The frozen comparison covers 18 releases of nine public packages across Maven, NuGet, RubyGems and Packagist. The CycloneDX fixture includes a synthetic application's dependency graph with explicit transitive log4j and Symfony component links. It includes older affected releases, releases fixed for selected issues and packages with zero matches in the captured databases. Zero matches is a corpus observation.

| Measure | Observed |
| --- | ---: |
| Shared advisory and PURL pairs | 75 |
| Depsentry-only pairs | 5 |
| Trivy-only pairs | 10 |
| Depsentry total | 80 |
| Trivy total | 85 |
| Jaccard agreement | 0.8333 |
| OSV records captured | 69 |
| Unsupported range entries skipped | 223 |
| Unsupported corpus PURLs or unmapped Trivy findings | 0 |

The first expanded run exposed two distinct issues. OSV enumerated Composer versions with a leading `v` that the matching SBOM versions omitted. Depsentry now queries both forms for numeric Composer releases, including older SQLite snapshots. Trivy classified the test SBOM's packages as Composer but used unqualified component names. The corrected corpus uses `vendor/package` names and a fresh Trivy capture against the same cached database. The unchanged historical four-component fixture still has 46 shared pairs. Its corrected Depsentry replay adds four Composer findings.

### Independently checked differences

- Symfony's maintainer confirms CVE-2020-5255 affects HttpFoundation 4.4.0. That was a Depsentry false negative before matching Composer's version prefix. Both tools reported it in the corrected comparison. [Symfony advisory](https://symfony.com/blog/cve-2020-5255-prevent-cache-poisoning-via-a-response-content-type-header)
- The Rack maintainers list the two Depsentry-only Rack advisories for the selected 2.0.8 and 3.2.6 releases. These four candidate positives were confirmed, and the cached Trivy database predates the advisories. [Rack advisory GHSA-frgv-948x-h96g](https://github.com/rack/rack/security/advisories/GHSA-frgv-948x-h96g) · [Rack advisory GHSA-r243-pfwh-7rpx](https://github.com/rack/rack/security/advisories/GHSA-r243-pfwh-7rpx)
- Symfony independently confirms HttpFoundation 7.4.0 is affected by CVE-2026-118514. The advisory aliases were absent in the frozen OSV input. This is a confirmed false negative in the tested Depsentry snapshot. The ten Trivy-only pairs cover six CVEs absent from that input. Other pairs were left unadjudicated. [Symfony advisory](https://symfony.com/blog/cve-2026-118514-head-requests-bypass-the-methods-option-of-access-control-and-firewalls-incomplete-fix-for-cve-2026-45075)

The comparison contains no independently confirmed current false positive. It is not an exhaustive labeled corpus. The newest OSV advisory modification in the capture was December 3 at 00:15 UTC. OSV data was captured at 09:49 UTC. The Trivy DB was updated December 2 at 19:16 UTC, downloaded at 20:15 UTC and had a next update of December 3 at 19:16 UTC. The capture ran Trivy 0.73.0 locally with update checks disabled. The data is an explicit snapshot, so ongoing freshness is controlled by the operator.

Offline replay uses the frozen OSV records and recorded Trivy pairs. It tests upgrade and downgrade versions, exact matches and bounded SEMVER, rejects malformed CycloneDX before fetching data, and leaves unsupported ecosystem-specific ranges, Git intervals and qualifiers outside the match. The corpus is small and comparison agreement does not establish general detection parity. Trivy remains the default and fallback.

From the backend directory, replay with `python -m p2.phase05.compare_corpus <depsentry-closure-corpus.cdx.json> --fixture <depsentry-closure-reference.json> --details`.

[Frozen corpus](fixtures/depsentry-closure-corpus.cdx.json) · [Frozen reference](fixtures/depsentry-closure-reference.json) · [Machine-readable results](closure-comparison.json) · [Composer version reference](https://getcomposer.org/doc/articles/versions.md)
