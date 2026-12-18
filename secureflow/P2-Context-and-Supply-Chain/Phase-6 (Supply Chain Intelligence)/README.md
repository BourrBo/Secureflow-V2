# Phase 6 (Supply Chain Intelligence)

**N2.8 and follow-on N2.9**

The opt-in signal route attaches existing, operator-reviewed records for malicious packages, typosquats, slopsquats, licence policy and abandoned packages. Records require an exact versioned PURL, a source and an observation time. Malicious-package observations require an OSV MAL reference. The other categories use configured trusted hosts. The service consumes reviewed snapshots and does not infer labels from name similarity or a missing feed.

Set `P2_SIGNALS_ENABLED`, `P2_SIGNALS_SNAPSHOT` and `P2_SIGNALS_TRUSTED_HOSTS` for controlled local use. The endpoint is `GET /api/p2/v1/projects/{project_id}/scans/{scan_id}/sboms/{digest}/signals`. Live feed acquisition and source verification are separate acceptance work. AI-BOM remains deferred.

Use the digest-pinned envelopes in the [operator configuration](<../Phase-7 (Hardening and Handoff)/REMEDIATION_CONFIGURATION.md>) for curated, OSV MAL and license policy input. An OSV record must be unwithdrawn and cover the exact release or a supported SEMVER interval. The policy checks SPDX identifiers and flags a compound expression when every declared alternative contains an explicitly denied term. A term with an exception needs an explicit policy entry for the combined term. Spelling or inactivity alone cannot establish curated label provenance.


## Phase 6 cleanup checkpoint

The existing route now evaluates the five categories from pinned permitted evidence. Registry/reference, AI attestation and maintenance inputs are implemented under the two opt-in local envelopes. Existing curated records display as declared. Current maintenance findings, reviewed confirmations, candidates and SPDX matches show source and freshness context. See the [acceptance report](PHASE_6_ACCEPTANCE_REPORT.md) and [source approval guide](PHASE_6_SOURCE_APPROVAL_GUIDE.md) for current behavior. The opening text records the preceding baseline.
