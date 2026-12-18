# Maven comparator root cause

## Exact v3 failure

The audited fixture used synthetic advisory `AUDIT-MAVEN-ORDER` for `audit.example:ordering` with the OSV ECOSYSTEM interval `[1-alpha1, 1.0)`. Apache Maven 3.9.11 orders `1-alpha1 < 1.beta2 < 1.0` and treats `1.beta2` and `1-b2` as equivalent. The v3 comparator accepted the scanned version and both bounds, skipped zero ranges, returned zero matches, and reported `supported_scope`. The source paths were `backend/p2/phase05/native_versions.py`, `osv_ranges.py` and `depsentry.py`. [Exact v3 replay](P2_THIRD_AUDIT_EVIDENCE/maven-before.log) · [Exact v4 replay](P2_THIRD_AUDIT_EVIDENCE/maven-after.log)

## Parser and interval correction

The previous Univers Maven comparator groups dotted qualifiers differently from Apache Maven. Its release-alias substitution addressed one alias while leaving the qualifier hierarchy intact. The new implementation retains Apache's nested item lists at separators and digit/qualifier transitions, removes trailing null items under the upstream rules, and implements the reference qualifier aliases, numeric widths, and comparison of lists against absent items. It keeps the existing concrete ASCII input profile. Source provenance and the Apache-2.0 license and notice ship next to the adaptation. The runtime remains pure Python. [Maven upstream source](https://maven.apache.org/ref/3.9.11/maven-artifact/xref/org/apache/maven/artifact/versioning/ComparableVersion.html) · [Python adaptation](../backend/p2/phase05/maven_version.py)

Interval sorting and querying now use the same Maven precedence. The existing OSV rules retain introduced inclusion, fixed and finite-limit exclusion, last-affected inclusion, and gaps between disjoint intervals. NuGet and RubyGems still use Univers and Composer retains its existing comparator. [OSV specification](https://ossf.github.io/osv-schema/)

## Coverage and snapshot transition

The index records its Maven range revision. A v3 native-range snapshot requires rebuilding and approval of the new digest before Maven ECOSYSTEM intervals can produce supported coverage. The original indexer could have paired or omitted events using the v3 ordering. Explicit version and declared SEMVER matches remain available during the transition. The engine reports `maven_range_reindex_required` for the affected Maven comparison.

The additive `match_state` response distinguishes `affected`, `not_affected_in_snapshot`, `unsupported` and `incomplete`. An affected response may also report partial coverage when a confirmed finding coexists with unevaluated data. A negative result is limited to the reviewed snapshot's coverage. Unsupported input and incomplete coverage cannot establish package safety. [Coverage regressions](P2_MAVEN_REFERENCE_VERIFICATION.md)
