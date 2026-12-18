# Graph rebuild runbook

Use a user session with access to the project. With P2 enabled, upload a CycloneDX 1.5 or 1.6 JSON document to `POST /api/p2/v1/projects/{project_id}/scans/{scan_id}/sboms`. The API returns its digest. Then call `POST /api/p2/v1/projects/{project_id}/graph/rebuild/{scan_id}/{digest}`. The dashboard's Dependency graph import performs both steps.

The rebuild replaces one stored projection in a transaction. Records have tenant-scoped identities and are sorted deterministically. The response reports unresolved dependency references, duplicate references and components lacking stable package identity. Check this reconciliation before relying on a partial graph.

Query the latest saved graph with `GET /api/p2/v1/projects/{project_id}/graph`, optionally adding `asset`, `kind`, `evidence_level`, `scanner`, `severity`, `reachability`, `limit` or `offset`. `GET /graph/paths/{asset_id}` returns bounded dependency paths. A parsed relationship supports a dependency path along explicit edges. A potential lead or a parsed relationship does not establish actual exposure or runtime reachability. No active testing is performed by these endpoints.

The input limit is 2 MiB per SBOM. A snapshot is capped at 2,500 asset nodes and 10,000 edges. An API request limits the page to 100 primary nodes or paths, with bounded adjacent edges. Path traversal depth is at most six. Follow `next_offset` while it is present. Database reads reject oversized legacy snapshots before traversal. Finding filters use scoped scanner-linked evidence.

For a refresh after scanner output changes, obtain a new scan instead of mutating the source SBOM. Rebuild against its stored digest. Re-run two-tenant isolation and bound tests after storage or policy changes. See the [Phase 2 rollback](<../Phase-2 (Asset Identity and Graph Storage)/ROLLBACK.md>) for reversing the projection schema.
