# Phase 0 (Ground Truth and Safety Net)

P2-0 provides draft version 1.0 Pydantic and TypeScript models with a shared JSON fixture. The fixture covers a parsed dependency edge, unknown SCA reachability and a P3-owned endpoint marked `NOT_TESTED`. The read-only mock uses a test-supplied tenant and project scope. The [audit](BASELINE_AUDIT.md) records which roadmap features exist in the supplied snapshot.

U2.4 adds parser canaries for Trivy filesystem, Trivy container, Semgrep and Checkov reports. The characterization tests also pin a known fingerprint and exercise `insert_findings` with a mocked PostgreSQL boundary. The tests use synthetic scanner reports and stub EPSS. They exercise the existing parsers and persistence call shape. Scanner execution, live PostgreSQL, Supabase RLS and contract review have separate acceptance gates.

From `backend/`, with the backend requirements, pytest and Ruff installed, run the tests and lint checks.

```sh
python -m pytest -q tests "../secureflow/P2-Context-and-Supply-Chain/Phase-0 (Ground Truth and Safety Net)"
ruff check --config pyproject.toml "../secureflow/P2-Context-and-Supply-Chain/Phase-0 (Ground Truth and Safety Net)"
```

From `secureflow/`, use the existing frontend npm lockfile to check the TypeScript contract.

```sh
npm ci
npm exec -- tsc -p "P2-Context-and-Supply-Chain/Phase-0 (Ground Truth and Safety Net)/contracts/tsconfig.json"
```

When a scanner pin changes, compare the new scanner's output from a synthetic input with `fixtures/scanner-canaries.json`, refresh the affected fixture and its pin, then run the canaries. Keep external lookups and customer artifacts out of the fixtures.

The [local setup](local/README.md) contains the provisional schema, tested development workflow and sanitized local schema export. The deployed schema, integration checkout and hosted CI remain separate validation gates. See [progress](../P2_PROGRESS.md).
