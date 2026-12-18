# Root causes and processing stages

| Finding | Reproduced v7 condition | Underlying inconsistency and v8 correction |
| --- | --- | --- |
| A8-01 | One native-compatible range and an adjacent partition covered the same releases, yet an equal-time revision aborted the rebuild. | Structural selection compared typed input rows. Depsentry now compares a per-scheme affected interval union and retains independent provenance differences. |
| A8-02 | .1234561Z and .1234562Z became a false tied revision. | Typed Depsentry discarded the fractional tail from the shared parser. Staging, ordering and persistence now retain it. |
| A8-03 | Legacy.Widget yielded exact and native range matches. Lowercase legacy.widget missed both on the same pin. | Former SQL used the canonical spelling and one inferred request spelling. Bounded pre-resolution discovers archived spelling aliases and applies them to all matched lookup paths. |
| A8-04 | A valid digest-approved MAL record with NuGet 1.2.3.0 omitted installed 1.2.3 while showing evaluated coverage. | Validation used the native comparator while confirmation used literal equality. Authoritative exact matching and tie comparison now share the NuGet VersionRelease key. |
| A8-05 | Host denial correctly withheld an MIT policy and retained MAL, but both policy and aggregate read evaluated. | Legacy routing inferred scope from successfully loaded bytes. The policy must pass independent host eligibility, and SPDX coverage is reported from actual declarations. |

The unchanged eighth-audit suite reproduces these conditions through callable and authenticated API paths. Full source references, impacts and independent criteria remain in the audit and the [resolution matrix](P2_FINDINGS_RESOLUTION_MATRIX.csv).

The follow-on browser check found that the reviewed feed's cutoff still used a microsecond-only issue time. When the revision and issue times matched at higher precision, the truncated cutoff made the revision appear later than the feed. The P2 reader now carries the envelope's tail through the MAL eligibility comparison. [Reproduction and correction](A8_02_TIMESTAMP_PRECISION_VERIFICATION.md)
