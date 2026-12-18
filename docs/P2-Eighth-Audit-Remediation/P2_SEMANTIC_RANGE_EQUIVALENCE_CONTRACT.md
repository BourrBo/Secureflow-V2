# Semantic range equivalence

Events are parsed using the existing OSV release rules. The union signature is compared only within the same canonical package and version scheme. Endpoints compare by the appropriate ecosystem comparator. The union preserves open ends, actual gaps and inclusive last_affected versus exclusive fixed or limit behavior. It never enumerates releases. An adjacent interval at the preceding endpoint closes a gap only when that endpoint is included by the second interval.

Eligibility applies before semantic comparison. Unsupported or malformed range information remains a gap. Material source, withdrawal, validity, schema-specific metadata and limit declarations remain distinct. An equal coverage union alone does not erase meaningful provenance differences. Scope and event semantics are never inferred from unordered arbitrary arrays.

Depsentry compares union signatures for tied revisions, then deterministically publishes an existing valid representative. Distinct single-revision physical layouts retain their original row-budget meaning. MAL uses union membership in its supported range scheme and retains unresolved gaps. Resource limits remain explicit.

[OSV range definitions](https://ossf.github.io/osv-schema/) · [Independent range cases](A8_01_RANGE_EQUIVALENCE_VERIFICATION.md)
