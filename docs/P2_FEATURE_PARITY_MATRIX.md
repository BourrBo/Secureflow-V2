# V2 and original P2 feature parity

> Historical integration record. For the December 4 remediation and its current verification, see [the v2 handoff](P2_FINAL_REQUIREMENT_CLOSURE_MATRIX.md).

Inputs are the original remediated P2 checkout, the V2 archive's baseline receipt and the two roadmaps. Phase folders, runtime routes, data contracts and regression tests were compared separately.

| Phase | Original capability and V2 implementation | Evidence and remaining limits |
| --- | --- | --- |
| 0 · Ground truth | Versioned Python, JSON and TypeScript contracts and scanner canaries. V2 uses native relative parser inputs, an additional scoped project-risk lookup and the same scanner pins. The characterization tests still assert the original identity, triage and source snippet behavior. | Exact collection receipt and Phase 0 characterization. Main and planned integration branch are wired in the workflow. Hosted enforcement and release review remain external. |
| 1 · Supply-chain evidence | CycloneDX 1.5/1.6 intake and immutable P2 evidence, per-target coverage, provenance, OpenVEX history, scoped CSAF publication and pinned container intake. V2's existing CycloneDX 1.7 compatibility endpoints remain, and both outputs calculate the same scanner-input hash. Native VEX export resolves reviews only against unique affected component versions in the current SBOM. | Digest-pinned public container and ZIP fixture tests, two separate users, invalid scan ownership checks, schema validation, unreviewed and ambiguous VEX checks, exact-review approval, history and deletion tests. A private provider and canonical storage decision remain external. |
| 2 · Identity and storage | Existing scoped identities, normalized dependency projection, supported IaC artifact consumption, PostgreSQL graph persistence and reconciliation. V2 core entities remain owner-scoped. | Deterministic rebuild, foreign artifact rejection, all eight forward migrations and transactional recovery. Organization and endpoint identity require upstream models. |
| 3 · Paths and UI | V2's pre-existing project potential-path page remains. P2's dependency graph adds evidence levels, VEX, scoped persisted V2 risks and KEV, filters, bounded paths, table view and lazy expansion. | Authenticated browser and API smoke in enabled and disabled modes. Scope and request limits tested. Provider-authenticated environment evidence and production operating limits remain open. |
| 4 · Reachability | Six source scanner adapters retain passive semantics. The scoped intake handles supported Go evidence and provisioned assessor records. Observations age out even within a current envelope, and missing engine identity fails closed. | P2 assessment, filtering, cross-user and time/digest tamper tests. See the reachability table below. |
| 5 · Depsentry | Same feature-gated, offline and read-only comparison against an indexed snapshot. Trivy remains the default and fallback. | Frozen corpus and withdrawal/supersession tests. Production corpus creation, approval and refresh remain operational work. |
| 6 · Signals | Same verified optional feed, source trust, malicious OSV signal and licensing paths. Original acceptance includes optional AI-BOM, which remains deferred. | Fresh, stale, altered, and mismatched-scope fixture verification. Live approved sources and policy governance remain external. |
| 7 · Hardening | All source test IDs retained, including the role fixture and migration recovery. V2 adds scoped risk, shared evidence protection and real organization membership boundary tests. | Complete test ledger, A01–A12 matrix, archived input receipts, and package extraction validation. Production schema matching and a second independent audit remain external. |

## Reachability status by source

| Scanner | Existing passive evidence | Independent implementation and verified intake | Required external evidence |
| --- | --- | --- | --- |
| SAST | Rule and location can be recorded. The V2 finding model has no source-to-sink trace. | Render unknown without a completed scoped scanner-flow record. Reject wrong-scope, incomplete and insufficiently evidenced negative records. | Authoritative trace producer and approved evaluation environment. |
| SCA | A known installed version gives package presence only. | Supported Go receipt parser, exact package/version/advisory verification, digest and freshness enforcement. | A trusted producer of completed reports for real scans. Other language support requires a validated producer and data contract. |
| IaC | Finding rule and resource records can surface review context. | Accept scoped evaluated configuration and supported resource observations. Where omitted, connectivity and evaluated exposure remain unknown. | Authoritative inventory and runtime control-plane evidence. |
| Secrets | Detector and file establish that a match was found. | Existing redaction and customer review record types can carry scope and evidence. | Credential validity or customer validation must come from an approved authority. |
| DAST | Stored tool alert is available for review. | Receipts can refer to review that has already occurred under authority. | Active reproduction, automated validation and sandbox execution are outside the delivered scope. |
| Container | Known installed image components are recorded with input and digest provenance where available. | Distinguish inventory from deployment and runtime claims, and accept a scoped recorded observation when provisioned. | Approved deployment inventory or runtime producer. |

[P2 acceptance matrix](P2_ACCEPTANCE_MATRIX.md) · [Exact test reconciliation](P2_TEST_RECONCILIATION.md)
