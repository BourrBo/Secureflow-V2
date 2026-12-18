# Offline advisory database

The existing SQLite snapshot builder selects reviewed revisions, keeps withdrawal and supersession safety, and treats conflicts conservatively. Explicit versions and supported range events remain separate. It now records seen active package identities and counts invalid exact-version records independently of skipped range records. Inputs are sorted by advisory ID for stable bytes across record order. The data for unlisted packages now reports missing advisory coverage.

The selected 82 public records rebuilt with zero skipped intervals and the reverse-order snapshot produced identical bytes. Tests also cover exact duplicate rows, withdrawal without resurrection, cross-ecosystem names, invalid lists, absent packages, and approved read-only operation. Comparison aliases remain grouped for the benchmark. Native advisory IDs are preserved in the runtime response.
