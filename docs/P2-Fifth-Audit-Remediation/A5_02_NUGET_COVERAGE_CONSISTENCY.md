# A5-02 · NuGet coverage consistency

**Requirement N2.6.** In `backend/p2/phase05/depsentry.py`, unsupported-version accounting and the literal exact query were independent. The historical `unversioned` fixture returned one unsupported version and simultaneously returned an affected match.

The index rejects malformed NuGet explicit releases through the verified native comparer. Reading both existing and new approved snapshots applies the same version predicate before matching. NuGet-equivalent exact releases use the comparer’s normalized numeric and prerelease representation with build metadata removed, preserving the evidence PURL and existing source IDs. The bounded package-index read marks truncation; direct literal matches for supported releases remain available. Separate range-evaluation gaps are returned as `unsupported_range_version_inputs`. A valid affected exact release can coexist with partial coverage for a separate interval.

Tests include legacy malformed rows, valid affected and unaffected exact releases, prereleases, normalized variants, multiple native intervals, mixed advisory data and separate range coverage. The frozen public comparison reproduced its four original outputs byte for byte; no label or snapshot pin was changed.

[NuGet version reference](https://learn.microsoft.com/en-us/nuget/concepts/package-versioning) · [Frozen parity](evidence/frozen-parity.json)
