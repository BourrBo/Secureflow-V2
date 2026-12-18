# Native version consistency

| Ecosystem | Exact-release identity | Supported range comparison |
| --- | --- | --- |
| Maven | Existing artifact coordinate spelling | Pinned ComparableVersion plus supported OSV SEMVER |
| NuGet | Shared native VersionRelease key, ignoring build metadata and prerelease case | Existing native NuGet ordering plus OSV SEMVER |
| RubyGems | Existing exact registry spelling | Existing Gem::Version-equivalent comparator plus OSV SEMVER |
| Packagist | Existing reviewed Composer release spelling profile | Existing native Composer ordering plus OSV SEMVER |
| npm | Existing supported exact release, including historical numeric declarations | Existing OSV SEMVER scope |
| PyPI | Existing exact release scope with PyPI admission validation | Existing supported OSV scope |

The pinned oracle run separately verifies Apache Maven T01 and the four-ecosystem mechanism. This version expands no ecosystem support claim.

[Native comparator run](evidence/native-live.log) · [Maven](evidence/maven.log)
