# A8-04 native version matching

The unchanged Auth case now returns both known MAL signals for NuGet 1.2.3 versus 1.2.3.0 and its unrelated sibling. The shared selector follows native VersionRelease semantics for zero revision, prerelease case and SemVer build metadata. It distinguishes different nonzero revisions and prerelease numbers. Unsupported and malformed versions remain uncertain. Exact matches survive a separate uncomparable range with partial coverage.

Equivalent NuGet installed spellings count as one authoritative result per advisory. Original evaluated PURLs and eligible evidence timestamps remain visible. Ties use the same native key as runtime exact selection.

[NuGet version reference](https://learn.microsoft.com/en-us/nuget/concepts/package-versioning)
