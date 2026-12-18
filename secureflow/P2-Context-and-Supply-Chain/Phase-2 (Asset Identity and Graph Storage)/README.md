# Phase 2 (Asset Identity and Graph Storage)

**N2.1 and N2.2**

P2 asset IDs hash the tenant, asset kind and complete canonical identifier. Repository IDs include repository host/path and full commit. Packages use versioned PURLs. Images use SHA-256 digests. IaC IDs use the source, relative file location and resource address. Endpoint IDs use the service, HTTP method and normalized path template.

The PostgreSQL projection rebuilds from explicit SBOM component references and dependencies. It records unresolved and duplicate references, and preserves an application root with a stable BOM reference even without a PURL. It projects packages, scanner-backed repository revisions, explicit image digests and detached Checkov resources from approved scoped artifacts. Source relationships retain their customer or scanner origin. Endpoint projection awaits authoritative inventory. [Artifact configuration](<../Phase-7 (Hardening and Handoff)/REMEDIATION_CONFIGURATION.md>)

The graph uses composite user/project/scan/document keys, foreign keys within P2, owner-read RLS and bounded reconstruction. Organization assignment remains nullable until P4 publishes the tenancy contract. See the [rebuild runbook](<../Phase-7 (Hardening and Handoff)/REBUILD_RUNBOOK.md>).

[002_live_scope.sql](migrations/002_live_scope.sql) adds restrictive SQL reads requiring a live matching owner, project and scan across the five P2 tables. A disposable database verified positive scope, wrong project, other owner, deleted scan and rollback. The live development database retains the original migration state.
