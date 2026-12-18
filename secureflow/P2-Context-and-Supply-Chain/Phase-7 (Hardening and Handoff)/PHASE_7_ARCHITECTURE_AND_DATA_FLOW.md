# P2 architecture and data flow

```mermaid
flowchart LR
  A[Existing Auth session] --> B[Owner, project, scan checks]
  F[Native projects, scans and findings] --> B
  S[Trivy or customer SBOM] --> E[Digest-keyed P2 evidence]
  B --> E
  E --> V[Append-only VEX review and separate publication grants]
  E --> G[Typed bounded PostgreSQL projection]
  G --> P[Evidence ladder and graph API]
  R[Existing P1 score and KEV] --> P
  T[Approved scoped P3 and P4 evidence receipts] --> C[Reachability consumer]
  C --> P
  E --> D[Pinned Depsentry advisory comparison]
  E --> I[Pinned supply-chain signal evaluator]
  P --> U[Existing graph and accessible table]
  I --> U
```

Core identity uses the existing project, scan and finding identifiers. Queries join the recorded user/project/scan scope and digest. Canonical graph asset constructors live in `backend/p2/phase02/identity.py`. The graph persists under `sf_p2` using one typed graph implementation. Existing native Attack Paths remains a host feature and may receive the owner-gated P2 wording patch.

P2 consumes one P1 risk score, documented P3 endpoint subjects and approved P4 evidence formats. The local P2 modules introduce no duplicate findings table, risk engine, organization registry, endpoint inventory, sandbox, SecretStore or unsupported cloud/identity/runtime graph. Native SBOM/VEX and scoped P2 evidence continue to coexist under S06.

[Migration evidence](PHASE_7_MIGRATION_AND_RECOVERY_REPORT.md) · [S06 decision](PHASE_7_S06_FINAL_DECISION_STATUS.md)
