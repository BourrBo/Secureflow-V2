# Depsentry ecosystem-native ranges

N2.6 now compares concrete Maven, NuGet, RubyGems and Composer release versions against OSV `ECOSYSTEM` ranges. In v2 the index supported explicit affected versions and declared `SEMVER` intervals. It skipped the native events, even when the advisory supplied concrete bounds. The indexed ranges now retain their OSV type so the read path chooses the corresponding release comparator. Older SQLite snapshots remain readable. Rebuild and reapprove v3 native-range snapshots before relying on their Maven ECOSYSTEM range coverage. [OSV range specification](https://github.com/ossf/osv-schema/blob/main/docs/schema.md)

| Ecosystem | Verified release behavior |
| --- | --- |
| Maven | Qualifier order through alpha, beta, RC, final and service packs. The final/GA/release aliases compare equally. Compound disjoint intervals and a one-release inclusive interval are covered. [Apache Maven](https://maven.apache.org/pom.html#version-order-specification) |
| NuGet | Four-part legacy versions, numeric prerelease segments, case-insensitive prerelease labels and build metadata precedence. [NuGet package versioning](https://learn.microsoft.com/en-us/nuget/concepts/package-versioning) |
| RubyGems | Numeric segments, additional release segments, lettered prereleases and normalized trailing zeros. [RubyGems patterns](https://guides.rubygems.org/patterns/) |
| Composer and Packagist | Concrete tags with up to four numeric parts, optional `v`, dev/alpha/beta/RC/stable/patch ordering, numbered prereleases and build metadata. [Composer versions](https://getcomposer.org/doc/articles/versions.md) · [Composer VersionParser 3.4.4](https://github.com/composer/semver/blob/3.4.4/src/VersionParser.php) · [PHP version ordering](https://github.com/php/php-src/blob/PHP-8.4/ext/standard/versioning.c) |

NuGet and RubyGems retain AboutCode Univers 32.0.1. Maven uses an Apache-2.0 adaptation of Apache Maven ComparableVersion 3.9.11 that preserves qualifier grouping at separators and digit transitions. Composer retains the concrete tag and stability comparator. [Apache Maven source](https://maven.apache.org/ref/3.9.11/maven-artifact/xref/org/apache/maven/artifact/versioning/ComparableVersion.html) · [v4 Maven verification](P2_MAVEN_REFERENCE_VERIFICATION.md)

The index interprets an introduced event as inclusive, fixed as exclusive and last affected as inclusive. An introduced event of `0` opens the lower bound, and `limit: "*"` denotes an unbounded upper limit. Multiple introduced/fixed intervals preserve gaps. Alternative finite limits end at the greatest bound in the ecosystem order. An equal introduced and last-affected version identifies a single affected release. Explicit affected versions and legacy Composer `v` alias matching still work. [OSV event definitions](https://github.com/ossf/osv-schema/blob/main/docs/schema.md)

OSV inputs encode compound and wildcard release sets with event boundaries or explicit releases. Registry dependency solver expressions such as Maven or NuGet brackets, a Ruby pessimistic constraint, Composer caret or union strings and a literal `1.*` in a release-valued field are invalid snapshot boundaries. Git ancestry, unresolved Composer branches and qualified PURLs are outside the demonstrated scope. A skipped range, unorderable inventory release or unsupported PURL makes the relevant comparison partial. Supported rows in the same snapshot can still report matches.

Snapshot approval, digest and age checks, read-only evaluation, withdrawal, supersession and finding provenance are preserved. The opt-in Depsentry endpoint runs a parallel offline advisory comparison. Trivy remains the default and fallback. [Phase 5 guide](<../secureflow/P2-Context-and-Supply-Chain/Phase-5 (Depsentry SCA Engine)/README.md>) · [Reference results](P2_DEPSENTRY_REFERENCE_CORPUS.md)

See the [v4 coverage states and snapshot transition](P2_MAVEN_COMPARATOR_ROOT_CAUSE.md#coverage-and-snapshot-transition).
