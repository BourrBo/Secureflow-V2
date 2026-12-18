# Phase 4 (Reachability Adapters)

**N2.4**

The common mapping accepts the scanner-specific statuses in the Phase 0 contract and requires completed, referenced evidence for conclusive assessments. Missing and failed analysis return `UNKNOWN`. Unsupported scanner modes use `NOT_SUPPORTED` where the contract defines it. The scoped finding endpoint reports passive scanner-specific context. SCA and container may report stored versioned component presence, secrets can report a detector observation without raw evidence, and DAST remains review-only. Missing native Semgrep flow and evaluated Checkov input produce UNKNOWN with a reason.

| Analyzer | Support in this package | Live dependency |
| --- | --- | --- |
| SCA Go | OSV-Scanner 2.7.1 adapter contract and fixture tests | P4 sandbox and trusted OSV result mapping |
| Other SCA languages | Unsupported for this Go adapter | Reviewed engine support and fixtures |
| SAST, IaC, secrets and containers | Scanner-specific evidence handling with synthetic observations | Trusted evidence producers |
| DAST | Passive review and evidence contract | Existing authorized evidence provider |

The checked OSV-Scanner 2.7.1 CLI describes Go support and experimental Rust. This adapter accepts Go output and downgrades incomplete or ambiguous call-analysis results. [Tagged OSV-Scanner source scanning documentation](https://github.com/google/osv-scanner/blob/v2.7.1/docs/scan-source.md)

The HTTP adapter accepts optional assessments from an operator-configured, digest-pinned evidence feed. A receipt must match the user, project, scan, finding and scanner, name the supported evidence type, and carry version, completion and evidence references. Negative results require full analysis scope. Reviewed DAST receipts require an authorization reference. The pinned Go adapter also checks the exact module, version and advisory. Experimental Rust stays disabled. Details remain passive or inconclusive when trusted analysis is unavailable. [Reachability feed configuration](<../Phase-7 (Hardening and Handoff)/REMEDIATION_CONFIGURATION.md>)

## Phase 4 cleanup checkpoint

See the [current scanner and language support matrix](PHASE_4_SCANNER_LANGUAGE_SUPPORT_MATRIX.md), [receipt gates](PHASE_4_RECEIPT_SECURITY_REPORT.md) and [acceptance report](PHASE_4_ACCEPTANCE_REPORT.md). Existing legacy notes above describe the baseline.
