# Depsentry architecture

The existing P2 read-only endpoint evaluates PURLs from an owned stored SBOM through a separate offline comparator. The Trivy scanner still generates normal findings. The engine recognizes the four package URL types and uses existing package, project, scan and finding identities.

Reviewed OSV records enter the existing atomic SQLite builder. It selects revisions, applies withdrawal and successor rules, indexes explicit versions and supported ranges, and records coverage. The route authenticates the stored SBOM, verifies SHA-256 and approved issuance age, deserializes those bytes, and queries in SQLite read-only mode. The coverage envelope preserves positive matches, identifies absent packages, and reports malformed versions, unhandled ranges and old Maven comparison gaps. No parallel engine, findings table or risk score was introduced.
