# Phase 1 baseline audit

**December 4, 2026 · U2.2, U2.3 and N2.7**

The starting point is the verified Phase 0 archive with SHA-256 `90498a3697601352c2f5db2dcfbe1d253014f113bfb3486a772bbfe5d81d5122`. The three protected archives were hashed before work. The phase tree and current integrations remain the foundation. The original roadmaps, Claude follow-up, four Codex audit generations, Phase 0 register and evidence, S06 handoff and Phase 1 documentation establish the baseline.

| Entry point                | Observed behavior at intake                                                                                                                                                                                                                                                |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /api/container/scan` | The legacy request body is a string. The route opens a project/scan and calls `pinned_container_scan` without a resolver. With P2 enabled an explicit digest is validated, while an ordinary tag goes to Trivy unchanged. A malformed digest reaches the generic 500 path. |
| Registry integration scan  | Uses the existing owner-scoped integration and credential adapter. For a selected repository and matching prefix the provider tag adapter can supply a digest. Missing or ambiguous resolution retains the legacy tag flow without a P2 verified-pin claim.                |
| Scanner                    | `backend/scanners/container_runner.py` invokes the pinned Trivy binary with per-process provider environment where configured. P2 pinned flow asks for inventory.                                                                                                          |
| Native evidence            | The native container path stores CycloneDX 1.7 linked to the scan/project. Native findings and canonical dedup stay in V2.                                                                                                                                                 |
| P2 evidence                | Existing scoped digest-keyed CycloneDX, versioned PURL and dependency capture, input/observation provenance, review history and separate final authority. A missing pin on the legacy enabled route records unavailable evidence.                                          |

A pre-change harness used synthetic data and mocked scanner/database operations to confirm the mutable tag call, the malformed-input status and the existing provider resolver selection. It made no network request. [Baseline replay](PHASE_1_EVIDENCE/baseline-reproduction.log) · [Ownership and pending patch](PHASE_1_SHARED_ROUTE_OWNERSHIP.md)
