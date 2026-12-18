# Digest-pinned container replay

## Before

The real second-audit run used Trivy 0.73.0 and a cached pinned Alpine digest. Both scans succeeded and persisted inventories. The earlier assertion compared lifecycle fields as if they were intrinsic scanner facts. A further replay also exposed a genuine V2 matcher defect. Two affected packages shared the same tool identifier for one CVE. The tool-ID-first lookup could attach both repeated detections to the same canonical package. The package-scoped fingerprint was already available.

Two independent raw invocations showed different top-level CreatedAt and ReportID values while the scanner Results were identical. Those values legitimately distinguish two full input receipts.

## After

The canonical lookup now requires the package fingerprint when consulting a tool ID and retains the fingerprint fallback. Existing IDs, fingerprints and triage state are preserved. Historical rows are left intact. Unambiguous package-level continuity now holds for the collision in the real replay.

The original test ID compares every field in the second response to the verified first response with its exact stored canonical pointer. It requires nonempty findings, different scan IDs, per-scan agreement between native and P2 captures, distinct complete-input digests, stable scanner-content digests, and identical inventory and dependency structure. The scanner-content digest excludes the two observed volatile fields from a separate property. The full input hash continues to identify the actual report for each scan.

The fixed public image was alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc. The executable and database hashes are recorded in the evidence directory. The advisory DB was deliberately frozen on its recorded Dec 2 snapshot. Trivy ran offline and locally cached image resolution was used. Current database freshness and a private registry credential and manifest exchange need separate operational verification. [Executable and database evidence](P2_SECOND_AUDIT_TEST_EVIDENCE.md)
