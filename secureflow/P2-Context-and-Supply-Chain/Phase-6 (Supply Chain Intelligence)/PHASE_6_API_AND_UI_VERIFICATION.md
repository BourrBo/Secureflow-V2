# API and UI verification

The existing endpoint is `GET /api/p2/v1/projects/{project_id}/scans/{scan_id}/sboms/{digest}/signals`. Use the authenticated project's existing scan identifier and imported SBOM digest. The authorized response contains stable `signals`, `truncated`, `producer_coverage` and `legacy_coverage`. A disabled feature or missing authorized scope yields 404, missing authentication yields 401 or 403, and an unavailable configuration yields a sanitized 503. There is no public write, approval or publisher route.

The existing dependency graph reads the endpoint only when the user opens **Supply-chain signals** in the graph's provenance section. The selected project, scan and digest identify the query in both views. The panel labels a candidate **Unconfirmed candidate**, provides time, source, rule, references and limitations, and reports availability, coverage and truncation. The browser check uses an authenticated owned SBOM and a pinned synthetic candidate. Both UI builds continue to use the existing opt-in context switch.

**Browser evidence.** Both modes passed. In enabled mode the same approved synthetic candidate appeared in the table and graph. The disabled mode recorded no P2 requests. Intercepted synthetic responses exercised empty, unsupported, stale and server-error handling. [Signal panel](PHASE_6_EVIDENCE/browser-enabled-signals.png) · [Enabled graph](PHASE_6_EVIDENCE/browser-enabled.png) · [Disabled graph](PHASE_6_EVIDENCE/browser-disabled.png)

[API verification and regression](PHASE_6_REGRESSION_RESULTS.md)
