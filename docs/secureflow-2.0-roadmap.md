# SecureFlow 2.0 Product and Delivery Plan

## Product direction

**SecureFlow is a security risk operating platform:** it connects normalized findings to exploit intelligence, affected assets, ownership, remediation and evidence. The product promise is: *understand which findings matter, why they matter, who should fix them, and whether the fix worked.*

The product loop is **Detect → Understand → Prioritize → Fix → Verify → Prove**. Existing scanner integrations remain the detection layer; the roadmap invests first in trustworthy context and workflows, not scanner count.

## Current foundation (from this repository)

- FastAPI backend and React/Vite dashboard, with Supabase Auth/Postgres/RLS.
- Scanner adapters for Semgrep, Trivy, Checkov, custom secrets detection and ZAP; the README's “five scanners” represents six scan categories because Trivy covers SCA and containers.
- Unified `Finding` model, project-scoped deduplication, lifecycle/ownership, CI gate and PDF/JSON/SARIF/CSV reporting.
- EPSS retrieval and a priority service already exist. The current priority model is EPSS-only for CVE findings and CWE/severity weighted for others; it is not the proposed contextual organizational risk score. The finding model also notes priority values may not be wired on all ingestion paths. Confirm and close that gap before building on these values.
- ISO 27001 mapping exists. Do not present control mapping as complete continuous compliance evidence until evidence lineage and control status are implemented.

## Implementation progress (17 Nov 2026)

- **Phase 1 application work:** project environment, declared exposure, criticality, sensitivity and owner team are now editable. Risk score v2 uses available project context; changing context recalculates existing canonical findings. The CI gate accepts optional risk thresholds and a fail-on-KEV policy and fails closed for unknown required scores/statuses. Project summaries include highest finding risk and KEV counts.
- **Phase 2 first slice:** project-scoped graph/attack-path API and dashboard route connect declared public exposure to active high-impact findings and vulnerable components. Paths are explicitly potential, have bounded query size, and require user-owned project access.
- **Operational steps still required:** apply `backend/scripts/migrate_dedup_lifecycle.py` to each target database, then run `backend/scripts/backfill_risk_scores.py` so historical findings receive KEV status and risk score v2. Until that backfill runs, risk/KEV gate criteria intentionally fail closed for affected CVEs or unscored findings.
- **Phase 2 limitation:** the initial graph draws only relationships SecureFlow can derive from project/finding/dependency records and user-declared project context. It does not yet ingest verified runtime topology, identity edges or data-store connectivity, so paths are candidate triage leads rather than proven exploit chains.
- **Phase 3 initial implementation:** Trivy SCA and container scans now persist CycloneDX 1.7 JSON inventories. Inventory completeness is explicitly marked incomplete; VEX reviewer assertions are versioned in an audit table, editable from finding details and exportable as CycloneDX VEX. No reachability claim is made. The database migration must be applied before these endpoints can serve SBOM/VEX data.
- **Phase 3 progress:** Reports now display the latest SBOM generation time, component and vulnerability counts, source-file fingerprints and source targets; exports are disabled until a scan has generated an inventory. SCA scans hash lockfiles/manifests when the Trivy target resolves to a file inside the checked-out/uploaded project. Container SBOMs and unavailable/oversized/out-of-root files remain explicitly unhashed. Each SBOM records its scan ID. Offline SBOM/VEX regression coverage is in `backend/tests/test_sbom_service.py`.
- **Validation limitation:** generated documents pass CycloneDX 1.6 schema validation for fields shared with 1.7. The installed CycloneDX validator only bundles schemas through 1.6, so a full 1.7 schema validation remains outstanding.
- **Code checks (17 Nov):** frontend TypeScript check and production build pass; touched backend modules pass Ruff and Python compilation; all three SBOM/VEX/provenance regression tests pass. The broader backend suite has environment-dependent failures: a code-context test attempts to change into `/` (denied by this Windows sandbox), report tests require `pymupdf`, and a root-level container test needs Trivy's online vulnerability DB.
- **Phase 3 remaining:** validate against the full 1.7 schema and representative Trivy outputs; add evidence-backed reachability for supported ecosystems; and only then enrich dependency risk with defensible license/maintenance data.

## Product principles

1. **Explain every score.** Show contributing signals, provenance, timestamps, missing context and a link to the underlying finding. Keep CVSS, EPSS and SecureFlow risk distinct; never label an EPSS rescaling as organizational risk.
2. **Be honest about coverage.** “Unknown” is not “not exposed,” and “not analyzed” is not “not reachable.” Show confidence and data freshness.
3. **Make context attributable.** Every asset, relationship, ownership value, KEV match and evidence item has a source and last-seen time.
4. **Tenant boundaries apply everywhere.** New tables, graph queries, exports, background jobs and AI tools must preserve organization/project authorization and Supabase RLS.
5. **Human approval for consequential actions.** AI may explain or draft; patch creation, credential rotation, gate policy changes and external writes require explicit configured authorization and auditable approval.
6. **Ship in slices.** Start with reliable data and a useful analyst workflow; defer speculative claims and platform breadth.

## Target architecture

```mermaid
flowchart TD
  SC[Existing scanners and integrations] --> N[Finding normalization and deduplication]
  N --> F[(Findings and scan history)]
  AS[Asset inventory and ownership] --> G[Context relationship layer]
  F --> G
  TI[Threat intelligence: EPSS and CISA KEV] --> R[Risk engine]
  G --> R
  F --> R
  R --> AP[Attack path analysis]
  G --> AP
  AP --> UI[Analyst and executive experiences]
  R --> UI
  UI --> REM[Remediation workflow]
  REM --> V[Rescan and verification]
  V --> F
  F --> EV[Evidence and audit exports]
  R --> EV
```

**Implementation approach:** keep Supabase/Postgres as the source of truth. Represent the initial graph as tenant-scoped relational entities and typed edges with indexed foreign keys; add recursive SQL/CTEs for bounded paths. Use a graph database only after measured query/scale needs justify synchronization and operational cost. Keep scoring and path generation in backend services, not frontend heuristics. Treat external intelligence as cached, timestamped enrichment with graceful degradation.

## Delivery phases

### Phase 0 — Baseline and product contract

- Inventory finding ingestion paths, migrations, API schemas, UI routes and deployment constraints.
- Confirm score computation and persistence across SAST, SCA, IaC, secrets, DAST and container results; document the meaning of each existing priority field.
- Define tenant/organization ownership rules, supported asset types, confidence vocabulary, data retention and audit events.
- Add representative synthetic fixtures for a public API → service → vulnerable dependency/finding → sensitive data asset path.

**Exit:** a reviewed data dictionary, threat model and measurable acceptance criteria; no ambiguity between scanner severity, EPSS, CVSS and organizational risk.

### Phase 1 — Trustworthy context and threat signals (first release)

- Add a normalized asset inventory (projects, repositories, deployed services, environments, endpoints, containers and data assets as supported by available integrations).
- Add source, owner/team, environment, exposure, criticality, data sensitivity, last-seen and confidence fields. Unknown values stay explicit.
- Add CISA KEV enrichment with source timestamp, match status and resilient refresh/cache behavior; retain EPSS as a separate signal.
- Implement a versioned, configurable SecureFlow risk score with a transparent factor breakdown. Start with signals the product can substantiate; make exposure, reachability and asset criticality neutral/unknown until evidence exists.
- Persist score version, input snapshot/provenance and calculation time. Recompute when material context or intelligence changes.
- Surface score and explanation on finding details, project summaries and exports; align the CI gate with an opt-in threshold and explain the decision.

**Exit:** reproducible scores; a user can understand why a finding ranked highly; KEV/EPSS freshness is visible; missing signals never silently lower risk.

### Phase 2 — Security graph and attack paths

- Model typed nodes and edges for project, service, endpoint, finding, dependency, identity and data asset, adding only relationships supported by evidence.
- Build a bounded, explainable attack-path query from exposed entry point to finding and high-impact asset. Include path evidence, confidence, ownership and remediation actions.
- Add an attack-path list/detail view and executive summary of the highest-impact paths; link every node to its source record.
- Add authorization, cycle/size limits, query budgets and tests for cross-tenant isolation before enabling graph exploration broadly.

**Exit:** paths can be traced to evidence and are labeled “potential” where relationships are inferred; disconnected/incomplete data is not represented as proof of safety.

### Phase 3 — SCA reachability and supply chain evidence

- Establish package/dependency inventory and manifest/lockfile provenance. Generate CycloneDX SBOM first; consider SPDX based on customer demand.
- Add reachability only for ecosystems and analyzers with validated call-graph support; record analyzer, version, scope and confidence. Explicitly distinguish reachable, not-reachable-within-analysis-scope and unknown.
- Add VEX lifecycle (affected, not affected, under investigation, fixed), justification, author, timestamp and export. Keep VEX decisions reviewable and auditable.
- Add dependency risk context (KEV, fix availability, license, package freshness/maintenance) only where source data is available and defensible.

**Exit:** an auditor can reproduce the SBOM/VEX output and a developer can see why a dependency is prioritized; unsupported ecosystems remain marked unknown.

### Phase 4 — Remediation and verification workflow

- First deliver deterministic remediation guidance, owner assignment, ticket-ready tasks and fix-version recommendations.
- Add AI explanations and patch suggestions grounded in authorized source snippets and finding evidence; redact secrets and constrain access to the user's tenant.
- Add an approval-based branch/PR workflow after provider scopes, audit events, branch protections and failure handling are defined.
- Verify through targeted rescan and relevant tests; close a finding only when the verification evidence meets a defined rule. Preserve reopen/history behavior.

**Exit:** a complete finding lifecycle demonstrates suggested fix → human review → patch/PR → scan/test evidence → verified status, with safe failure and rollback paths.

### Phase 5 — Executive risk and continuous evidence

- Add a CISO view for risk trend, critical exposure, KEV, attack paths, SLA/debt and ownership, with filters and drill-through to evidence.
- Build continuous compliance evidence from actual scans, gate decisions, remediation history and approvals. Extend beyond ISO 27001 only when each control mapping and evidence requirement is reviewed.
- Add exports/audit packs with timestamps, scope, score methodology version and known coverage gaps.

**Exit:** all top-level indicators reconcile to the underlying scoped records and reports state coverage and time range.

### Phase 6 — Platform extensions (select by customer demand)

Prioritize API security/OpenAPI tests, external attack surface, policy-as-code, secrets response/rotation, runtime security, AI application security and MCP/agent integrations based on customer validation and operational readiness. These are separate product investments, not prerequisites for the initial risk-intelligence release. Require explicit scopes and least privilege for discovery, mutations and agent tools.

## First release scope (recommended)

1. Close the priority computation/persistence gap across every scanner ingestion path.
2. Add CISA KEV status and provenance alongside existing EPSS/CVSS.
3. Add a versioned, explainable risk score using only evidenced inputs.
4. Add minimal asset/environment/exposure/owner context, with unknown values visible.
5. Show explanations in finding detail, project overview, reports and optional CI gate rules.

Defer graph path claims until enough real relationships exist. In parallel, prepare graph-compatible relational entities so Phase 2 does not require a database migration to a graph vendor.

## Cross-cutting work required in every phase

- Supabase migrations and RLS policies; authorization tests for every new read/write path.
- API contracts and frontend types, loading/empty/error states, pagination and accessibility.
- Audit trail for user decisions and automated enrichment; source/version/freshness metadata.
- Data migration/backfill plan and rollback strategy for persisted score changes.
- Observability for enrichment failures, stale data, graph query limits, job retries and verification outcomes.
- Documentation of supported coverage, limitations and scoring methodology.

## Success measures

- Time to identify the top actionable risks in a project.
- Percentage of high-risk findings with an evidenced owner, environment and explanation.
- KEV enrichment coverage and freshness; enrichment failure rate.
- Analyst agreement with risk ranking and rate of score overrides.
- Reduction in time from finding to verified fix; reopened/false-closure rate.
- Reduction in findings requiring manual triage, segmented by scanner/ecosystem.
- Tenant isolation and score reproducibility across APIs, UI, exports and CI decisions.

## Decisions to settle before implementation

- Is the first customer workflow single-project developer triage or organization-wide CISO prioritization?
- Which deployment assets and integrations can reliably supply exposure, ownership and data sensitivity?
- Which ecosystems will be supported for reachability and SBOM/VEX at launch?
- Should the initial risk score be fixed-methodology or admin-configurable, and how are score versions communicated?
- What must be true before the CI gate blocks on contextual risk?
- Which AI model/provider and data handling policy are acceptable for source context and PR generation?

## Recommended next implementation step

Run Phase 0 as a short codebase audit, then implement the Phase 1 slice in order: score-path audit → KEV enrichment → evidence-backed context fields → versioned score service/API → UI explanations and optional gate integration. Treat the graph, reachability and AI remediation work as subsequent milestones gated by data quality and customer validation.
