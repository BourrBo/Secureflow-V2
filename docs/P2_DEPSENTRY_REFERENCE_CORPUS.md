# Frozen Depsentry reference corpus

## Ecosystem expectations

The frozen native fixture contains 44 labeled package-version queries across 10 groups. Expected results derive from the ecosystem specifications and the two advisory sources below. Synthetic records exercise boundary behavior with distinct package identities. Each case rebuilds or queries the shared offline SQLite fixture through the regular Depsentry index and comparison path. [Fixture](<../secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/fixtures/depsentry-native-reference.json>) · [Per-case results](P2_NATIVE_CLOSURE_EVIDENCE/native-reference.json)

| Outcome | Queries |
| --- | ---: |
| Correct match | 21 |
| Correct exclusion | 19 |
| Incorrect match | 0 |
| Missed match | 0 |
| Explicitly unsupported | 4 |

Two deliberately unindexable range records exercise Git ancestry and an invalid registry expression. The other unsupported queries exercise a Composer branch alias and a Maven PURL qualifier. The evaluator requires partial coverage for the unsupported cases. Supported cases cover exact boundaries, gaps, inclusive single and multiple release intervals, prereleases, build metadata and bounded or unbounded wildcard forms expressed as OSV events. [OSV schema](https://github.com/ossf/osv-schema/blob/main/docs/schema.md) · [Comparator references](P2_DEPSENTRY_NATIVE_RANGE_CLOSURE.md)

- Symfony HttpFoundation CVE-2020-5255 verifies affected, unaffected and fixed tags around the selected 4.4 and 5.0 release lines. [Symfony advisory](https://symfony.com/blog/cve-2020-5255-prevent-cache-poisoning-via-a-response-content-type-header)
- Newtonsoft.Json GHSA-5crp-9r3c-p9vr verifies releases below the fixed 13.0.1 boundary, the fixed release and a later release. [Reviewed advisory](https://github.com/advisories/GHSA-5crp-9r3c-p9vr) · [Maintainer release](https://github.com/JamesNK/Newtonsoft.Json/releases/tag/13.0.1)

From the backend directory on PowerShell, using the installed backend requirements:

```powershell
$phase = '../secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)'
$env:PYTHONPATH = (Get-Location).Path
python "$phase/test_native_reference.py"
python -m p2.phase05.compare_corpus "$phase/fixtures/depsentry-closure-corpus.cdx.json" --fixture "$phase/fixtures/depsentry-closure-reference.json" --native-ranges --details
```

Both commands use frozen inputs and run without network access. Omitting `--native-ranges` on frozen comparison replay reproduces the historical range profile.

## Historical Trivy agreement replay

The same 18 releases, 69 OSV advisories and recorded Trivy 0.73.0 findings produced 75 shared pairs, five Depsentry-only and ten Trivy-only pairs. Jaccard agreement was 0.8333. The historical profile skipped 223 range records. The native profile skipped zero on this input and preserved the pair totals. The replay measures coverage and scanner agreement on the fixed sample. [Native replay](P2_NATIVE_CLOSURE_EVIDENCE/legacy-corpus-native-comparison.json) · [Historical comparison and independent adjudication](<../secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/CLOSURE_COMPARISON.md>)

The historical comparison confirmed four Depsentry-only Rack pairs and one Trivy-only Symfony pair. The latter advisory was absent in the captured OSV input and remains a known missed match in that snapshot. The remaining differences retain their earlier unadjudicated status. These are separate from the 44 labeled native cases. [Maintainer-advisory references and replay details](<../secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/CLOSURE_COMPARISON.md>)

The historical OSV capture is from December 3, 2026 at 09:49 UTC. Trivy's cached DB was updated on December 2 at 19:16 UTC and downloaded at 20:15 UTC. The labeled advisory cases freeze selected advisory version boundaries. Feed freshness, feed completeness, an approval and refresh schedule, and any comparison threshold for changing scanner policy require the feed and release owners. [External gates](P2_REMAINING_EXTERNAL_BLOCKERS.md)

## v4 Maven reference

The original 44 cases remain intact. v4 adds the exact T01 interval, an Apache Maven comparator receipt, expanded boundaries and explicit v3 snapshot transition tests. [v4 verification](P2_MAVEN_REFERENCE_VERIFICATION.md)
