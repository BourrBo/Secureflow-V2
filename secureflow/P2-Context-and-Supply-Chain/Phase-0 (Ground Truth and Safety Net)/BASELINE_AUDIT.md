# P2 baseline audit

**P2-0 and U2.4** · December 3, 2026

The working snapshot has the FastAPI backend in `backend/` and the TanStack Start frontend in `secureflow/`. It has no Git metadata. A read-only inspection of the GitHub repository identified in the project README covered its visible branch heads. `main` and `p4-ashish` pointed to `b43045350307c9f59d7733c2c3e01617a3c0c93f`; `dast-working` pointed to `f6d7d39623afaed3c76ffd200cd1ed1caa58d4de`. The inspection covered the application trees at those heads and in the supplied snapshot. Separately hosted or unshared branches remain outside this audit.

| Area | Confirmed in the supplied snapshot | Implication for P2 |
| --- | --- | --- |
| Existing findings | `backend/models/finding.py` and `backend/services/dedup_service.py` define the finding contract and scanner-specific fingerprints. `insert_findings` links repeat detections to existing canonical findings. | Keep project, scan and finding IDs and preserve canonical triage. Add P2 evidence through extension records. |
| SCA | `backend/routes/sca.py` uses Trivy filesystem scans for Git URLs and ZIP uploads. Its parser keeps package name, installed and fixed versions, ecosystem, CVE and severity. | Phase 1 needs a dependency-evidence extension for PURLs and topology. |
| Container scans | `backend/scanners/container_runner.py` passes the image reference to `trivy image`. No digest resolution is present in that path. | U2.3 needs digest resolution, storage and reproducibility verification. |
| SBOM, VEX and provenance | The SCA and landing pages mention SBOM. Reports labels project rows as SBOM, but the Download action calls the existing PDF report endpoint. No SBOM persistence or generation, VEX reviewer history, or provenance implementation was found. | U2.2 and N2.7 begin from a missing baseline in this snapshot. Reuse an existing implementation if the integrator supplies one. |
| Context, paths and risk | No project-context or attack-path implementation, CISA KEV flag or versioned risk payload was found. The existing priority service remains in use. | U2.1 has no view to compare. Phase 3 depends on the Phase 2 graph and P1's versioned risk/KEV contract. |
| Data and deployment | Core storage uses PostgreSQL through `backend/services/db_service.py` and filters core records by `user_id`. Organizations are present in `backend/integrations/store.py`. The core table definitions are outside this snapshot. | Validate the live core schema and migration order with the integrator before attaching P2 records. Organization isolation requires P4's tenancy contract. |
| Scanner pins | The Dockerfile specifies Trivy `v0.73.0`. `backend/requirements.txt` pins Checkov `3.3.16` and Semgrep `1.176.1`. | Keep the existing pins. The canaries tie fixture review to pin changes. |

The [local schema export](local/LOCAL_SCHEMA_EXPORT.sql) comes from the isolated Supabase container. The [schema inventory](local/README.md#schema-provenance) distinguishes verified source requirements from provisional local DDL. The original deployed schema and its RLS policies remain pending with the integrator.
