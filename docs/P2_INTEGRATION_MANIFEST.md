# P2 integration manifest

> Historical integration record. For the December 4 remediation and its current verification, see [the v2 handoff](P2_SECOND_AUDIT_REMEDIATION_REPORT.md).

| Path | Ownership and reason |
| --- | --- |
| `secureflow/P2-Context-and-Supply-Chain` | Eight phase folders with original implementation records, SQL, tests and graph UI. Phase 0 gains the V2 preflight and updated characterization setup. Phase 7 gains V2 test wiring and risk regression. |
| `backend/p2` | Phase-owned executable code. Package markers support protected build discovery. Capture records unpinned inventory as unavailable. The graph reads V2's persisted risk fields. |
| `backend/main.py` | Mount the scoped P2 route groups on the normal FastAPI app. |
| `backend/routes/sca.py`, `container.py`, `backend/integrations/app.py` | Reuse the existing scan execution and finding persistence for opt-in evidence capture. Resolve selected registry digest under existing identity/permission checks. |
| `backend/scanners/trivy_runner.py`, `container_runner.py` | Enable package inventory for P2 callers through an optional flag. |
| `backend/routes/projects.py`, `findings.py` | Translate an explicit P2 hold conflict to HTTP 409 using the named database constraint. |
| `backend/requirements.txt`, `requirements-test.txt` | Declare P2 libraries and the pre-existing PDF regression dependency. |
| `backend/Dockerfile`, `Dockerfile.protected`, `.github/workflows/ci.yml` | Preserve Trivy version and verify release checksums. Include P2 in protected builds and plan canary coverage for the V2 branch. |
| `secureflow/src/routes/dashboard.context.tsx`, `AppSidebar.tsx`, `src/lib/api.ts` | Register the P2 graph, add opt-in dashboard navigation, and reuse the authenticated API client. |
| `backend/.env*.example`, `secureflow/.env*.example` | Provide disabled-by-default flags and local configuration placeholders. |
| `README.md`, `docs/P2_*` | Entry point, acceptance criteria and verification records for this integration. |

[P2 changed-file register](P2_INTEGRATION_FILES.csv) lists every added, adapted, merged, or removed path with SHA-256 inventory entries. The original P2 manifest remains in its phase tree.
