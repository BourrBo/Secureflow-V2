# Phase 5 acceptance

## v8 eighth-audit remediation

The immediate historical independent verdict is 11/13 on v7. The v8 candidate contains the local corrections and execution evidence for A8-01 through A8-05. The ninth independent review is pending. [Current developer evidence](../../../docs/P2-Eighth-Audit-Remediation/P2_EIGHTH_AUDIT_REMEDIATION_REPORT.md)


## v7 developer remediation

The historical seventh independent result is 11/13 on v6. This v7 candidate addresses A7-01 through A7-05. Separate independent verification is pending. See the [v7 implementation, regression evidence and scope](../../../docs/P2-Seventh-Audit-Remediation/P2_IDENTITY_CONFLICT_VERIFICATION.md).


## v6 candidate

v6 keeps package catalog and scan-wide coverage separate. The sealed package contains original and added case sources. Trivy remains the default and fallback.

[v6 evidence](../../../docs/P2-Sixth-Audit-Remediation/P2_SIXTH_AUDIT_REMEDIATION_REPORT.md)

**Independently implementable N2.6 work is complete. Full N2.6 acceptance remains open.**

The local run retained T01, validated the four comparison profiles, built a 400-evaluation public corpus, re-ran pinned Trivy beside the existing engine, and corrected misleading coverage and invalid input behavior. The earlier archives, migrations, recovery scripts and prior audit decisions are preserved. The known source-relative false positive remains visible and requires source-owner review.

Controlled integration remains F, with 0/14 full roadmap requirements and 0/6 production controls cleared. [External gates](PHASE_5_EXTERNAL_BLOCKERS.md) · [Accuracy report](PHASE_5_ACCURACY_AND_COVERAGE_REPORT.md)


## v5 fifth-audit remediation

A5-01 and A5-02 maps to N2.6. CycloneDX metadata components enter the existing evaluator and valid NuGet exact matching is distinct from partial range coverage. See the [remediation report](../../../docs/P2-Fifth-Audit-Remediation/A5_01_CYCLONEDX_ROOT_COMPONENT.md). The previous phase text remains historical.
