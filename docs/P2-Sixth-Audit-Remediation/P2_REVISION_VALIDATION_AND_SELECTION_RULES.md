# OSV revision validation and selection

The applicable OSV 1.9.3 contract uses UTC timestamps. The P2 compatibility profile accepts Z and +00:00. Typed internal UTC dates remain supported. Raw null, booleans and numeric epoch values cannot control timestamps. Optional published metadata is validated when present. Raw Phase 6 order preserves additional fractional digits.

The approved feed envelope is verified before record parsing. Check MAL identity, package ecosystem/name and optional package URL consistency, exact release values and supported interval events. Absent or null affected arrays, empty selector objects and unsupported-only declarations provide no replacement package scope. They preserve earlier eligible results with partial coverage. An explicit empty affected list supplies empty scope. GIT ranges require a repository field, and valid unsupported selectors remain partial. Kept earlier evidence retains the selected original observation, digest and source.

Latest eligible revision controls. A valid withdrawal at equal time takes precedence. Conflicting equal-time active claims are left uncertain. Equivalent duplicate selectors deduplicate. Existing optional metadata unrelated to package authority does not determine the result.

[Official OSV schema](https://ossf.github.io/osv-schema/) · [Validation types](https://raw.githubusercontent.com/ossf/osv-schema/main/validation/schema.json)

