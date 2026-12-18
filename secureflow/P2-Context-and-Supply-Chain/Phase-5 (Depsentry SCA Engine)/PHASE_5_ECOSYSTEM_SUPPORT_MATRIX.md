# Ecosystem and range support

| Ecosystem | Concrete release and range support                                                                          | Scope boundary                                                                                                     |
| --------- | ----------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------ |
| Maven     | Apache ComparableVersion 3.9.11-compatible ordering, qualifiers, aliases and grouping.                      | Native range correctness requires a rebuilt v4-compatible index. Qualified or unresolved coordinates are excluded. |
| NuGet     | Four-part versions, release precedence, case-insensitive prerelease comparison and build metadata behavior. | Registry solver expressions are outside OSV release-boundary fields.                                               |
| RubyGems  | Numeric segments, release and prerelease precedence and trailing-zero equivalents.                          | Use concrete bounds. A RubyGems dependency requirement expression is outside the OSV release-valued field.         |
| Packagist | Composer concrete tags with optional v, stability qualifiers, numeric parts and metadata behavior.          | Unresolved branches and registry solver expressions remain unsupported.                                            |

The engine supports exact listed versions, declared SEMVER and native ECOSYSTEM intervals. It supports introduced, fixed, last_affected and limit under standard offline rules, including disjoint intervals. It does not infer a result from Git ancestry, invalid range syntax, unsupported PURLs or an absent advisory package.
