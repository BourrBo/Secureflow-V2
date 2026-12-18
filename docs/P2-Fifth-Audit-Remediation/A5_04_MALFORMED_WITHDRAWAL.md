# A5-04 · Malformed OSV withdrawal

**Requirement N2.8.** In `backend/p2/phase06/sources.py`, a truthy `withdrawn` value was treated as authoritative before revision selection. The independent case used `unknown-date` and the invalid later row suppressed the earlier eligible advisory.

Only timezone-aware UTC timestamps in the OSV timestamp shape can withdraw an advisory. UTC +00:00 is accepted for the existing frozen data. Absent or null withdrawal remains active. Malformed or out-of-snapshot withdrawal rows are excluded before revision selection. Earlier eligible records and unrelated assemblies are evaluated with their original source and classification. Conflicted eligible revisions still withhold their verdict, and valid current withdrawal is honored.

The API gives sanitized OSV-specific coverage without exposing raw rejected values. The optional P2 view shows when OSV coverage is partial. Expired or unapproved source checks remain in force. The previous Phase 7 test's date-only positive withdrawal fixture was updated to a UTC timestamp to continue checking successful withdrawal; its assertions stayed unchanged. All 21 independent audit assertions and the historical 108-case corpus stayed byte-identical.

[OSV schema](https://ossf.github.io/osv-schema/) · [Phase 6 evidence](evidence/stage-c.log)
