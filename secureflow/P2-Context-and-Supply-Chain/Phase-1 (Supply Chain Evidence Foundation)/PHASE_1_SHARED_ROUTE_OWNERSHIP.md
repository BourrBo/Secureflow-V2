# Shared route ownership and pending patch

The integration file register marks `backend/routes/container.py` as a shared merge item. The repository lists **Shivam (BourrBo)** as lead integrator and describes that role as owning scanner integration, finding lifecycle and deployment coordination. The supplied files show no separate personally named route owner or recorded approval for this patch. The owner role for the shared provider route is the V2 integrations owner, with the lead integrator as coordination point.

The approved edit set covers P2-owned helper, capture and evidence files, Phase 1 tests and reports, and the requested traceability updates. The main route, registry route, scanner, credentials, schema and flags retain their starting hashes.

## Exact pending wiring

The [review-only unified diff](PHASE_1_EVIDENCE/pending-shared-route.patch) specifies the minimum call-site wiring for the two shared routes. It is syntax-checked and has not been applied.

1. Bind `approved_container_digest_resolver` to a resolver approved for the authenticated principal and selected registry/repository. The proposed default supplies no adapter. For P2-enabled ordinary tags, that default returns a safe 503 until a trusted binding exists. An explicit digest works independently.
2. Before creating a scan, call `prepare_container_scan` on the request when P2 is enabled. For the approved provider route use its existing credential lookup and closure over its selected repository/tag adapter.
3. Execute `scan_prepared_container`, retain the original requested reference as project/scan context, and call existing scoped P2 evidence capture with that requested reference. Leave V2 scanner findings, SBOM generation and ownership in their current call paths.
4. Return the helper's sanitized 422/503/502 statuses. The proposed diff retains legacy handling when P2 is disabled and preserves current default flags.

Acceptance requires shared owner approval, tests against the exact approved adapter, authorization for private registry evidence, and an actual route test for 422, 503 and pinned scanning under enabled P2.
