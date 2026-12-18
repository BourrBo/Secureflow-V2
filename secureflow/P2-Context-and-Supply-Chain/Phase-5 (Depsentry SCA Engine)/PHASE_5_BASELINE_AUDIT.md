# Phase 5 baseline audit

The supplied Phase 4 archive matched its SHA-256. All 844 archive files matched the workspace, with 27 original workspace-only audit receipts retained. The pre-change recovery archive covered 871 eligible files. Intake reproduced 477 passing cases, three inherited Windows failures and two configured skips.

The roadmap sets a fixed four-ecosystem comparison beside Trivy. The Claude follow-up questioned meaningful comparison coverage. The Phase 0 reconciliation records an existing 18-release comparison, 44 labeled native cases and the T01 independent oracle. The Phase 5 comparison target therefore expands observed coverage while preserving the earlier accepted results. The live deployment threshold remains an owner decision.

The unchanged engine reproduced two coverage defects. A package wholly absent from a tracked snapshot could claim a supported negative. A malformed string in the versions field was iterated character by character, creating a false exact hit. [Intake recovery](PHASE_5_EVIDENCE/baseline-inventory.json) · [Defect replay](PHASE_5_EVIDENCE/baseline-reproduction.log)
