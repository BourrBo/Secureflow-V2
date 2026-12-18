# Systematic root cause analysis

| Defect class | Correction |
| --- | --- |
| Early returns, shared state, incomplete package results | Package caps record coverage and no longer terminate unrelated work. Admission, cumulative candidate rows and match output have separate budgets. |
| Malformed reviewed catalog rows | Type-check package identity and prevent fully unusable revisions from superseding otherwise usable earlier records. Preserve package-level coverage and valid supported intervals. |
| Unsupported exact release | Run the native concrete-release validator before indexing and exact comparison across four supported ecosystems. |
| Timestamp coercion and ordering | Reject boolean/numeric and malformed dates in both consumers. Preserve raw Phase 6 fractional revision ordering beyond Python clock precision. |
| Invalid result identity and list-order conflicts | Bound representable MAL identity/inventory entries, deduplicate equivalent selectors and prefer exact evidence before interval explanations. |
| Malformed raw revision | Validate raw package/range/withdrawal fields before selecting the controlling raw revision. Source selection remains one approved MAL feed. |

Phase 5 consumes typed operator-reviewed advisories and exports offline SQLite. Phase 6 consumes raw approved MAL releases and emits source-scoped signals. Phase 5 uses its intentional internal None for omitted withdrawal; Phase 6 distinguishes raw omission from explicit null. Timestamp shape and interval evaluation are shared. Findings and scans are distinct from match and coverage state.

[Findings register](P2_FINDINGS_RESOLUTION_MATRIX.csv)
