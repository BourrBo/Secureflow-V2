# P2 v4 final local acceptance matrix

These are implementation-agent assessments for targeted independent verification. The v3 audit supplies the evidence for previously accepted slices. The v4 replay rechecks those slices and the repaired Phase 5 implementation.

| Mandatory slice | Local assessment | Evidence |
| --- | --- | --- |
| P2-0 | Complete | Baseline characterization, contract checks and target preflight |
| U2.1 | Complete | Both browser modes and native Attack Paths behavior |
| U2.2 | Complete | Native SBOM and VEX authorization and scoped history |
| U2.3 | Complete | Digest-pinned container repeat scan and canonical dedup |
| U2.4 | Complete | Pinned scanner canaries and CI wiring characterization |
| N2.1 | Complete | Stable scoped identity, application roots and IaC fixtures |
| N2.2 | Complete | PostgreSQL graph, early admission, bounded rebuild and rollback |
| N2.3 | Complete | Stored risk context and approved evidence promotion |
| N2.4 | Complete as local consumer | Trusted fixture scope, freshness and conservative reachability states |
| N2.5 | Complete | Authenticated graph viewer, filters, evidence and expansion |
| N2.6 | Complete after T01 remediation | Exact Maven interval match, authoritative differential, unknown/unsupported handling and all original corpus cases |
| N2.7 | Complete for local interchange | Exact review and publication scope, lifecycle and existing format coverage |
| N2.8 | Complete | Sealed signal provenance, freshness, withdrawal and license policy |

| Measure | Implementation assessment |
| --- | ---: |
| Mandatory local slices complete | 13/13 |
| Mandatory slices with verified local behavior | 13/13 |
| Third-audit material local finding remediated | 1/1 |
| Original findings resolved locally | 12/12 |
| Original High findings resolved locally | 2/2 |
| Second-audit findings resolved | 6/7 |
| Original test IDs passing | 180/180 |
| Full roadmap acceptance | 0/14 |
| Production control areas cleared | 0/6 |

S06 still requires data owners to select the canonical evidence source and approve historical migration and compatibility. The local evidence boundaries and consistency reporting passed their regressions. Optional N2.9 AI-BOM remains deferred. The v4 candidate is ready for targeted independent verification. [Regression evidence](P2_THIRD_AUDIT_REGRESSION_EVIDENCE.md) · [External gates](P2_REMAINING_EXTERNAL_BLOCKERS.md)
