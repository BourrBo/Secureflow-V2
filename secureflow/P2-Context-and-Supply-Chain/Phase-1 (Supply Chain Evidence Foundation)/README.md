# Phase 1 (Supply Chain Evidence Foundation)

**U2.2, U2.3 and N2.7**

With P2 enabled, SCA runs preserve the current finding response and capture the Trivy package inventory separately. The extension preserves versioned PURLs, explicit dependencies and reported direct or indirect relationships. Provenance records the Trivy version, observation timestamp and hash of normalized input. Customer CycloneDX 1.5 and 1.6 documents are validated and kept by content digest.

The versioned scan endpoints under `/api/p2/v1/projects/{project_id}/scans/{scan_id}/sboms` list, import and export documents. The VEX routes append reviewer assessments and expose their history through a bounded cursor. OpenVEX is a reviewer draft. CSAF final export requires the named publisher configuration and separate exact-scope approval. The reviewer rationale is the impact explanation for `not_affected` and the mitigation guidance for `affected`. [Publisher and retention setup](<../Phase-7 (Hardening and Handoff)/REMEDIATION_CONFIGURATION.md>)

Direct container scans accept a caller-supplied image digest. A selected private-registry tag can use a digest returned by the existing provider tag adapter. Missing or ambiguous provider metadata retains the existing tag scan, with no digest-pinned evidence claim. A public image scan reproduced twice in the local app with Trivy 0.73.0. Live private credentials and provider resolution remain unverified.

Apply the dedicated Phase 1 migration through the [local setup](<../Phase-0 (Ground Truth and Safety Net)/local/README.md>). Scan context uses the current per-user scope.

CycloneDX uses the bundled strict schema validator. All four VEX statuses passed the OASIS CSAF 2.0 JSON Schema. The OpenVEX examples were parsed and merged by vexctl 0.4.4. [OASIS CSAF schema](https://docs.oasis-open.org/csaf/csaf/v2.0/os/schemas/csaf_json_schema.json) · [OpenVEX tooling](https://github.com/openvex/vexctl/releases/tag/v0.4.4)

Scanner inventory coverage is explicit at each result and the overall scan. The SBOM list exposes the persisted capture state, including failed and not-recorded captures. Scanner repository URLs and full revisions are recorded when Trivy reports them. The scanner's explicit PURL can link an SBOM component to one unambiguous stored finding under the same user, project and scan. The link is scoped to that scan and can differ between equivalent rescans. Customer SBOM properties cannot establish trusted provenance or finding links.

### OpenVEX artifact import

Apply [002_openvex_import.sql](migrations/002_openvex_import.sql) after the Phase 1 base migration in a disposable or approved environment. Enable `P2_VEX_IMPORT_ENABLED`. POST a reviewed OpenVEX 0.2.0 JSON document to `/api/p2/v1/projects/{project_id}/scans/{scan_id}/sboms/{digest}/vex/imports` using the owner session. The response gives the source SHA-256 and review IDs. The import writes original bytes and normalized reviewer decisions in one transaction. A byte-for-byte retry returns the same review IDs.

The limit is 256 KiB and 100 decisions. An import requires a rationale and exact versioned PURLs in the target SBOM. Duplicate product and vulnerability pairs are rejected before writes. Imported author and timestamps remain source claims. CSAF is export-only. The running development stack retains its prior schema with import disabled.

The new migration and [rollback](rollback/002_openvex_import.down.sql) were tested in disposable PostgreSQL using local Supabase Auth. Preserve the authorized source archive before rolling back an environment with customer data. The rollback retains normalized reviewer decisions.
