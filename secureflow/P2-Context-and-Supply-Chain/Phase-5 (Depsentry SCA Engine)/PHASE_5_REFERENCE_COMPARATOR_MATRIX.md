# Reference comparators and rights

| Ecosystem | Executed reference                                 | Test runtime and license                                              |
| --------- | -------------------------------------------------- | --------------------------------------------------------------------- |
| Maven     | Apache Maven ComparableVersion 3.9.11              | Verified official JAR, Microsoft OpenJDK 17. Apache 2.0.              |
| NuGet     | NuGet.Versioning 6.14.0, VersionRelease comparer   | Official net472 DLL loaded in isolated script invocation. MIT.        |
| RubyGems  | Gem::Version from RubyGems 3.5.22                  | Ruby 3.3.14, image pinned by SHA-256, network disabled. RubyGems MIT. |
| Packagist | Composer Semver 3.4.4 VersionParser and Comparator | PHP 8.4.28, image pinned by SHA-256, network disabled. MIT.           |

The runtime retains existing Python versions and introduces no application dependency. Reference binaries and third-party source trees are external verification inputs. Only scripts and reproducible results are packaged. The observed asset digests and container pin values are in the verification evidence. [Apache reference](https://maven.apache.org/ref/3.9.11/maven-artifact/apidocs/org/apache/maven/artifact/versioning/ComparableVersion.html) · [NuGet.Versioning release](https://www.nuget.org/packages/NuGet.Versioning/6.14.0) · [Gem::Version](https://docs.ruby-lang.org/en/3.3/Gem/Version.html) · [Composer license](https://raw.githubusercontent.com/composer/semver/3.4.4/LICENSE)
