# Activate P2 on an isolated V2 workspace

P2 defaults to disabled at both entry points. In that state V2 can run without applying the P2 schema. It also keeps incomplete upstream and publishing workflows unavailable until the operator has explicitly selected them. Existing SQL retention holds continue to apply once installed, regardless of the display flag.

## Enable the core graph and evidence

1. Verify the target schema in a disposable Supabase environment. Follow the [migration and rollback guide](P2_MIGRATION_AND_ROLLBACK_GUIDE.md) for preflight, the eight original migrations and the two added permission and publication migrations. The fixture core schema is only for disposable tests.
2. Install backend requirements from the backend directory with `python -m pip install -r requirements.txt`. Add `-r requirements-test.txt` for verification. From the frontend directory run `npm ci`. Use the pinned Trivy release for SCA and container capture.
3. Give the backend the intended `DATABASE_URL`, `SUPABASE_URL` and `SUPABASE_ANON_KEY`. Set `P2_CONTEXT_ENABLED=true`. For the verified loopback pair, set `CORS_EXTRA_ORIGINS=http://127.0.0.1:5194`. From the backend directory run `python -m uvicorn main:app --host 127.0.0.1 --port 8064`.
4. Give the frontend its public local `VITE_SUPABASE_URL` and `VITE_SUPABASE_ANON_KEY`, set `VITE_API_URL=http://127.0.0.1:8064` and set `VITE_P2_CONTEXT_ENABLED=true`. Run `npm run dev -- --host 127.0.0.1 --port 5194 --strictPort` in the frontend directory. Set that Vite flag before building a distributable frontend.
5. Sign in with the project owner's Supabase session and open **Dependency graph**. Select a project and scan. Import a supported CycloneDX document or use the evidence from an eligible new scan. Rebuild or select an existing graph, then open the provenance and evidence panels.

Normal flags use the exact strings above. Keep organization roles and API keys separate from the P2 user-session boundary. An organization membership grants no access to another account's P2 project.

## Optional capabilities

| Capability | Settings and expected behavior |
| --- | --- |
| OpenVEX intake | Set `P2_VEX_IMPORT_ENABLED=true` after the archive migration. A review remains a draft without actual publication approval. |
| CSAF publisher | Set the approved `P2_VEX_PUBLISHER_NAME` and HTTPS `P2_VEX_PUBLISHER_NAMESPACE`. A current private stored grant must match the exact review and scope before issuance. |
| Depsentry | Pair `P2_DEPSENTRY_ENABLED=true` with the approved `P2_DEPSENTRY_SNAPSHOT`, its `_SHA256` digest and `_ISSUED_AT` timestamp. Stale or altered input is unavailable. |
| Supply-chain signals | Set `P2_SIGNALS_ENABLED=true` with at least one approved snapshot family. Families are `P2_SIGNALS_SNAPSHOT`, `P2_LICENSE_POLICY`, and `P2_OSV_MALICIOUS_SNAPSHOT`. Each configured input requires its corresponding `_SHA256` value. Curated URL sources also require `P2_SIGNALS_TRUSTED_HOSTS` with the approved source host policy. |
| Scoped completed evidence | The `P2_ASSET_OBSERVATION_FEED`, `P2_REACHABILITY_FEED`, `P2_PATH_REVIEW_FEED` and `P2_GRAPH_ENVIRONMENT_FEED` each require their matching `_SHA256` pin. Use approved scoped records. Unsupported or insufficient assessment remains inconclusive. |

The [source configuration reference](<../secureflow/P2-Context-and-Supply-Chain/Phase-7 (Hardening and Handoff)/REMEDIATION_CONFIGURATION.md>) describes the evidence envelope and scope fields.

## Disable and verify

Set both `P2_CONTEXT_ENABLED=false` and `VITE_P2_CONTEXT_ENABLED=false` and restart or rebuild their respective services. After a session signs in, the sidebar hides Dependency graph. A direct visit to `/dashboard/context` gives a disabled message without issuing any P2 calls. Authenticated P2 API calls return 404. The V2 projects, Reports and Attack paths entry points remain available. The default behavior is identical when the flags are unset.

The browser smoke accepts explicit loopback `P2_UI_BACKEND_URL`, `P2_UI_FRONTEND_URL` and `P2_UI_AUTH_URL`. Use the same disposable project in `P2_TEST_DB_CONTAINER`, provide `P2_UI_SERVICE_ROLE` and `SUPABASE_ANON_KEY`, and point `P2_BROWSER_PACKAGE_JSON` at Playwright. Set `P2_UI_STACK` to `integration` or `integration-disabled` as appropriate. Keep local credentials in the test process environment.
