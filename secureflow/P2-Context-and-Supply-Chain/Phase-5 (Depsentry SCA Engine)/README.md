# Phase 5 (Depsentry SCA Engine)

**N2.6**

The opt-in Depsentry API compares existing SBOM PURLs against a read-only SQLite advisory snapshot. It accepts Maven, NuGet, RubyGems and Packagist. The indexer consumes explicit versions, OSV SEMVER intervals and OSV ECOSYSTEM intervals ordered by their native release comparator. It reports skipped range entries. Older snapshots remain readable. Rebuild v3 native-range snapshots from approved OSV records and reapprove the digest to restore Maven ECOSYSTEM coverage. The match state and coverage state disclose unsupported or incomplete comparisons. The matching result carries source and modification time.

Enable `P2_DEPSENTRY_ENABLED` and point `P2_DEPSENTRY_SNAPSHOT` at a prepared snapshot. Provision its SHA-256 in `P2_DEPSENTRY_SNAPSHOT_SHA256` and its approved RFC 3339 issuance time in `P2_DEPSENTRY_SNAPSHOT_ISSUED_AT`. The API accepts snapshots up to 32 MiB and seven days old. An exact hash verifies the loaded SQLite bytes before the read-only comparison. The endpoint is `GET /api/p2/v1/projects/{project_id}/scans/{scan_id}/sboms/{digest}/depsentry`.

The normal scanner and fallback remain Trivy. Indexed snapshots with coverage metadata count unhandled ranges for requested packages. Newly indexed snapshots also track unorderable version inputs. Snapshots without coverage metadata expose untracked coverage. A zero-match result with partial or untracked coverage cannot justify a clean finding. [OSV schema](https://github.com/ossf/osv-schema/blob/main/docs/schema.md) · [Native range scope](../../../docs/P2_DEPSENTRY_NATIVE_RANGE_CLOSURE.md)

From `backend/`, build a snapshot with `python -m p2.phase05.depsentry reviewed-advisories.json advisory-snapshot.sqlite`. The input is a JSON array with OSV `id`, `modified` and `affected` fields and a `source` matching the public OSV record URL. The latest accepted revision determines the indexed state. Preserve original `withdrawn` timestamps and supply `superseded_by` only with an operator-reviewed active replacement. Historical snapshots remain readable. The command publishes a new file only after indexing succeeds.

On December 3, 2026, the checked-in four-component corpus recorded a Trivy 0.73.0 result with 46 matches. The v4 legacy replay found 46 shared pairs and four Depsentry-only pairs after normalizing advisory aliases. The OSV queries returned 50 advisories, and the indexer skipped 164 range entries across the returned affected-package records. This sample covers these four exact package versions and the downloaded Trivy snapshot.

From `backend/`, run `python -m p2.phase05.compare_corpus <path-to-depsentry-corpus.cdx.json> --cache <trivy-cache-dir> --trivy <trivy-executable>`. The runner queries public OSV for the chosen corpus and then compares the local offline index with Trivy using its existing cache. [OSV query API](https://google.github.io/osv.dev/post-v1-query/)

Reproduce the frozen four-component comparison from `backend/` on PowerShell without network access, a Trivy binary or a database refresh.

```powershell
$fixtures = '../secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/fixtures'
python -m p2.phase05.compare_corpus "$fixtures/depsentry-corpus.cdx.json" --fixture "$fixtures/depsentry-reference.json"
```

The frozen fixture binds the normalized SBOM by SHA-256 and records Trivy DB metadata and sanitized public advisory inputs. To capture a new public comparison use `--freeze <new-fixture>` and the local Trivy executable and cache. Keep versions, source and unsupported range counts in the comparison record.

The [expanded comparison](CLOSURE_COMPARISON.md) covers 18 releases from all four ecosystems and includes independently reviewed discrepancies. Add `--native-ranges` to a frozen replay to evaluate the new range profile. Numeric Composer versions with or without a leading `v` can match the same advisory release. This also works with existing read-only SQLite snapshots. [Native reference corpus and replay commands](../../../docs/P2_DEPSENTRY_REFERENCE_CORPUS.md)

## Phase 5 cleanup checkpoint

See the [expanded fixed corpus](PHASE_5_CORPUS_DESIGN.md), [accuracy report](PHASE_5_ACCURACY_AND_COVERAGE_REPORT.md) and [offline replay](PHASE_5_OFFLINE_OPERATION_EVIDENCE.md). Historical comparison results above remain scoped to their original inputs. Missing advisory packages and invalid explicit-version records now report incomplete coverage.
