# Shared semantic architecture

| Operation | P2 authority | Consumers and scope |
| --- | --- | --- |
| Package coordinate and name equivalence | backend/p2/advisory_identity.py | Installed inventory, Depsentry and OSV advisory selectors. Existing asset identity and fingerprints stay stable. |
| Native precedence | backend/p2/phase05/native_versions.py | Existing Maven, NuGet, RubyGems and Composer parsers and comparator profiles. No new scoring or comparator system. |
| Exact NuGet version equivalence | nuget_release_key in native_versions.py | Depsentry catalogue keys and tie semantics. MAL validated exact releases and result deduplication. |
| OSV events and range semantics | backend/p2/phase05/osv_ranges.py | Shared bounded interval operations after consumer validation. Comparator defines endpoint equivalence. |
| Accepted timestamp and precise UTC representation | backend/p2/phase05/osv_metadata.py | Typed Depsentry snapshot selection, serialized records, persisted output and strict UTC MAL chronological selection. |
| Exact signed-feed issue time | backend/p2/phase00/evidence_feed.py and backend/p2/phase06/osv_advisories.py | The digest-verified reader carries the issue-time precision through MAL revision and withdrawal cutoffs. The existing feed verification contract still applies. |
| Revision eligibility and evidence authority | phase05/depsentry.py and phase06/osv_advisories.py | Typed reviewed SQLite builder and separately pinned raw MAL reader retain their distinct contracts. |
| Past snapshot compatibility | phase05/depsentry.py and phase05/routes.py | Eligibility, digest, size and age precede request-local read-only case resolution. |
| Source preapproval and category coverage | phase00/evidence_feed.py, phase06/signals.py, routes.py, licenses.py and sources.py | Pin, freshness, allowlist, classified SPDX result and combined truthfulness remain independent. |
| Downstream status | Phase 6 SignalEvidence.tsx | Existing graph/table panel surfaces unavailable source and unassessable SPDX declarations. |

[Pre-edit inventory](evidence/pre-edit-semantic-inventory.csv) · [Native comparator coverage](P2_NATIVE_VERSION_CONSISTENCY_MATRIX.md)
