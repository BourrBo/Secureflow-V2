# SecureFlow

**A full-stack application security platform that runs five scanners behind one REST API and one dashboard.**

SecureFlow scans source code, dependencies, containers, infrastructure-as-code and running web apps, then normalizes every result into a single finding model. Findings can be deduplicated across engines, triaged through a lifecycle, mapped to ISO/IEC 27001:2022 controls, exported as reports, and used to pass or fail a CI/CD pipeline.

<!-- Add badges once CI is set up, for example:
![CI](https://github.com/BourrBo/secureflow/actions/workflows/ci.yml/badge.svg)
-->

<!-- Add a hero screenshot: ![SecureFlow dashboard](docs/screenshots/dashboard.png) -->

## Highlights

| | |
|---|---|
| **5 scanners** | Semgrep (SAST), Trivy (SCA and containers), Checkov (IaC), a custom entropy-based secrets detector, OWASP ZAP (DAST) |
| **1 unified schema** | Every scanner output is normalized into one Pydantic `Finding` model with 40+ fields (severity, CWE, CVE, remediation guidance, and more) |
| **3 source integrations** | GitHub, GitLab, Bitbucket |
| **3 sign-in methods** | Email/password, Google, GitHub (Supabase Auth) |
| **4 export formats** | PDF, JSON, SARIF 2.1.0, CSV |
| **CI/CD gate** | `POST /api/gate/evaluate` returns a pass/fail decision for pipelines |
| **Per-user data isolation** | Supabase PostgreSQL with Row Level Security on projects, scans and findings |

## Features

### Scanning
- **SAST** with Semgrep, **SCA and container scanning** with Trivy, **IaC scanning** with Checkov.
- **Secrets detection** using a custom entropy-based detector.
- **DAST** with OWASP ZAP, run as an asynchronous background job with real-time progress reporting, so long scans never block dashboard requests. Scanning is disabled until an administrator configures exact `DAST_AUTHORIZED_ORIGINS`; private/non-global addresses are rejected and each ZAP connection is pinned through a loopback proxy to the validated IP. A strength selector (`LOW`, `MEDIUM`, `HIGH`, `INSANE`, default `MEDIUM`) controls attack intensity.
- **Scan sources:** connect a GitHub, GitLab or Bitbucket repository, or upload a ZIP.

### Binary analysis (APK and EXE)

Upload an Android `.apk` or a Windows `.exe` / `.dll` for **static** analysis. The file is parsed
as data inside an isolated, time- and memory-limited subprocess and is never installed, loaded or
executed.

- **APK**: manifest misconfigurations (debuggable, backup, cleartext, exported components), signing
  weaknesses (unsigned, debug key, v1-only, SHA-1), risky permissions, DEX/resource secrets and
  insecure-API indicators.
- **EXE**: exploit-mitigation flags (ASLR, DEP, CFG, SafeSEH), Authenticode presence, packing and
  entropy, unsafe imports and capability indicators, embedded secrets, URLs and endpoints.

Findings flagged as *indicators* are heuristics, not a malware verdict. Endpoints: `POST /api/apk/scan-local`,
`POST /api/exe/scan-local`. If your `scans.scan_type` column has a CHECK constraint, run
`python scripts/migrate_binary_scan_types.py` once.

Both scanners are licensable modules (`apk`, `exe`). With `SECUREFLOW_LICENSE_MODE=enforce` a licence must list them
(or `*` / `all`); licences issued before these modules existed need to be re-issued with
`scripts/issue_license.py --modules all`.

**Large uploads (APK up to 1.5 GB).** All limits are env vars in `backend/.env.docker`:

| Variable | Default | Meaning |
|---|---|---|
| `MAX_UPLOAD_APK_MB` | 1536 | Max APK size. |
| `MAX_UPLOAD_EXE_MB` | 512 | Max EXE/DLL size. |
| `BINARY_SCAN_TIMEOUT_SECONDS` | 900 | Analyzer time limit. |
| `BINARY_SCAN_MEMORY_MB` | 3072 | Memory cap floor for small files. |
| `BINARY_SCAN_MEMORY_OVERHEAD_MB` | 2048 | Cap = max(floor, file size + this). A 1.5 GB APK gets ~3.5 GB. |
| `BINARY_SCAN_MIN_FREE_DISK_MB` | 512 | Reject the upload if less than this would stay free. |

`MAX_UPLOAD_ZIP_MB` (source ZIPs) is a separate limit and does not affect APK/EXE uploads.

Resources for a 1.5 GB APK: the analyzer holds the whole APK in memory (measured peak about 1.6 GB for a
1.5 GB file). Give Docker Desktop **at least 6 GB RAM** (8 GB if you also run DAST/ZAP) via
`%UserProfile%\.wslconfig` (`[wsl2]` / `memory=8GB`, then `wsl --shutdown`). Disk: the upload is spooled to the
container's `/tmp` (WSL virtual disk) and copied to `backend/tmp_scans` (your host drive through the bind
mount), so keep about 1.5 GB free in each. Both copies are deleted when the scan ends; leftovers from a
crash are swept at startup. Behind Cloudflare's proxy on the free plan, uploads are capped at about 100 MB;
serve the API host DNS-only (grey cloud) for bigger files.

### Findings management
- **Cross-engine deduplication:** the same issue reported by several scanners is linked to one canonical record through `duplicate_of`, and no data is overwritten.
- **Finding lifecycle:** `Open`, `Triaged`, `Fixed`, `Accepted`, with owner and notes fields, updated through `PATCH /api/findings/{id}`.
- **Triage panel** with status badges and duplicate indicators in the dashboard.

### Compliance and reporting
- **ISO/IEC 27001:2022 Annex A** control mapping (`backend/mappings/iso27001.py`), shared by reports and dashboards.
- **Compliance scoring** excludes duplicates and resolved findings (`Fixed`, `Accepted`). It reports `assessed: false` instead of a misleading 100% when nothing has been scanned yet.
- **Reports** in PDF (ReportLab), JSON, SARIF 2.1.0 and CSV.

### CI/CD integration
- Authenticate with **`X-API-Key`** (organization-scoped keys, with fallback to legacy per-user keys) or a Supabase **Bearer** token.
- Organization-scoped API keys are denied access to core project/scan data until projects have an authoritative organization ownership relationship; project-specific legacy keys remain project-bound.
- **Decision gate** endpoint `/api/gate/evaluate` for automated pass/fail checks.
- A **Pipeline** dashboard page (`/dashboard/pipeline`) with copy-ready CI snippets.
- **SARIF 2.1.0** export for code-scanning tools.

## Architecture

```mermaid
flowchart LR
    U[Browser<br/>React dashboard] -->|Bearer token| API
    CI[CI/CD pipeline] -->|X-API-Key| API
    subgraph Backend
        API[FastAPI REST API] --> ORCH[Scan orchestration<br/>and background workers]
        ORCH --> SEM[Semgrep]
        ORCH --> TRV[Trivy]
        ORCH --> CHK[Checkov]
        ORCH --> SEC[Secrets detector]
        ORCH --> ZAP[OWASP ZAP]
        ORCH --> NORM[Normalizer<br/>Pydantic Finding schema]
    end
    NORM --> DB[(Supabase PostgreSQL<br/>Row Level Security)]
    API --> DB
    U -->|Auth| AUTH[Supabase Auth]
    AUTH --> DB
    API --> REP[Reports<br/>PDF / JSON / SARIF / CSV]
    API --> ISO[ISO 27001:2022<br/>control mapping]
```

**Design notes**
- The REST backend is decoupled from the frontend, and scanners are isolated behind a common runner and normalizer interface, so a new scanner means writing one adapter.
- Every core table carries a `user_id` and is protected by Row Level Security.
- Scans run in background workers. The API stays responsive while scans are running.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI, Pydantic, ReportLab |
| Frontend | React, Vite, TanStack Router, shadcn/ui, Tailwind CSS |
| Database and auth | Supabase (PostgreSQL, Row Level Security, Supabase Auth) |
| Scanners | Semgrep, Trivy, Checkov, OWASP ZAP, custom secrets detector |
| Infrastructure | Docker, Docker Compose |

## Security by design

SecureFlow processes untrusted code and untrusted targets, so its own hardening matters:

- **ZIP upload safety:** zip-slip and path-traversal protection, long-path-safe extraction (Windows), and cleanup of temporary scan directories, including a startup sweeper for orphaned scan folders.
- **API rate and request-size limits:** shared PostgreSQL-backed per-IP, per-user, per-API-key, and per-organization quotas; 429 responses include `Retry-After`. Ordinary bodies are limited to 10 MB by default, while local ZIP request bodies allow 205 MB by default.
- **SSRF prevention** on DAST target URLs.
- **Row Level Security** so users can only read their own projects, scans and findings.
- **Environment-file protection:** `.env` files are ignored except for `*.example` templates, and CI runs Gitleaks with secret redaction. Ignore rules do not untrack files already in Git; review and remove any previously tracked environment files separately, and rotate any real credentials found in repository history.
- **Generic error messages** to clients, with upstream error details logged server-side only.

## Getting started

### Prerequisites
- Docker and Docker Compose
- A Supabase project (URL and keys for the backend and frontend)

### Tested and supported OS matrix

| Environment | Status | Notes |
|---|---|---|
| Ubuntu LTS / Debian stable with Docker Engine or Docker Desktop | Primary target | CI currently executes backend tests on Ubuntu; production deployment guidance assumes Linux containers. |
| Windows 11 with WSL2 and Docker Desktop | Supported for Docker Compose; local native DAST/ZAP support retained | Use `setup.ps1`, Docker Desktop WSL2 integration, and Linux containers. Native Windows ZAP discovery remains best-effort via `ZAP_PATH`. |
| macOS with Docker Desktop | Supported for Docker Compose where the pinned dependencies provide matching container images | Intel and Apple Silicon should build the Linux containers for their respective architecture; no host-platform-specific scanner binary is required in Docker mode. |

The repository has automated backend tests for cross-platform path/ZIP cleanup and subprocess argument behavior, but P4-06 does **not** claim physical testing on Windows 11, macOS Intel, macOS Apple Silicon, or every Ubuntu/Debian release. Native bare-host scanner support depends on installing Semgrep, Trivy, Checkov, Git, Java, and ZAP for the host OS. Docker Compose is the recommended reproducible path.

GitHub Actions runs the backend and frontend matrix on Ubuntu, Windows, and macOS. Every runner installs pinned Python/Node dependencies, checks Python syntax, runs Ruff and the backend pytest suite, typechecks the frontend, and builds the production frontend bundle. Docker Compose configuration is validated on Ubuntu where Docker Compose is available. Scanner executable smoke checks report available tools and explicit skips; they do not assume Semgrep, Trivy, Checkov, or ZAP is installed. These CI results confirm runner execution only; they do not replace live platform or deployment validation.

### Run with Docker Compose

```bash
git clone https://github.com/BourrBo/secureflow.git
cd secureflow

# Docker Compose setup creates both Docker environment files from templates
./setup.sh
# On Windows PowerShell, use: .\setup.ps1

docker compose up --build
```

Fill in the generated `backend/.env.docker` and `secureflow/.env.docker` with your own values before starting Compose. Compose starts the backend and frontend, which connect to hosted Supabase PostgreSQL; it does not start a local PostgreSQL container. Check the exposed ports in `docker-compose.yml`, then confirm the backend is healthy at its `/health` endpoint.

For non-Docker local development, copy `backend/.env.example` to `backend/.env` and `secureflow/.env.example` to `secureflow/.env`, then fill in the required values.

Never commit real environment files. The root `.gitignore` excludes `.env` and `.env.*` while allowing example templates; ignore rules do not remove files already tracked by Git.

### Production Docker Compose deployment

The production stack requires a deployment-specific `Caddyfile`; it never mounts `Caddyfile.example` as the live configuration. Create the production file from the template without replacing an existing configuration:

```sh
cp -n Caddyfile.example Caddyfile
```

In Windows PowerShell:

```powershell
if (-not (Test-Path .\Caddyfile)) {
    Copy-Item .\Caddyfile.example .\Caddyfile
} else {
    throw "Caddyfile already exists; edit it without overwriting it."
}
```

Edit `Caddyfile` and replace `api.secureflow.company.com` with the real API hostname. Configure DNS to point that hostname to the deployment and allow inbound ports 80 and 443 for Caddy's certificate issuance and HTTPS traffic. The production Compose bind mount uses `create_host_path: false`, so `docker compose -f docker-compose.prod.yml up` fails rather than creating a directory if `Caddyfile` is absent. `Caddyfile` is ignored by Git; keep `Caddyfile.example` as the template.

Before starting the production stack, configure `backend/.env.docker` with `APP_ENV=production`, `TRUSTED_HOSTS` set to the API hostname, and `CORS_ALLOWED_ORIGINS` set to the exact browser frontend origin(s). Wildcard CORS origins are rejected in production. Then run:

```sh
docker compose -f docker-compose.prod.yml up -d --build
```

Production transport requirements:

- Deploy `Caddyfile.example` as `Caddyfile`, replace the example API hostname, and expose only ports 80 and 443. Caddy issues automatic HTTPS certificates and sends HSTS.
- Use HTTPS for `VITE_API_URL`, `VITE_SUPABASE_URL`, `SUPABASE_URL`, `GITLAB_URL`, OAuth callback URLs, and `INTEGRATIONS_FRONTEND_URL`. Production startup/build validation rejects HTTP origins and URL credentials, query strings, or fragments.
- PostgreSQL uses `sslmode=verify-full` for `DATABASE_URL` and `INTEGRATIONS_DATABASE_URL` when `APP_ENV=production`. Keep the DSN free of weaker `sslmode` values. If the database uses a private CA, provision the CA PEM at a container-visible path and set the standard libpq `PGSSLROOTCERT` or `sslrootcert` option; do not disable certificate or hostname verification.
- GitHub, GitLab, Bitbucket, Supabase, and FIRST.org HTTP clients rely on the platform/library certificate verifier. Do not add `verify=False`, `CERT_NONE`, rejected-certificate overrides, or `NODE_TLS_REJECT_UNAUTHORIZED=0`.

The Caddy container runs as UID `10001`. A restricted one-shot Compose service assigns the persistent `/data` and `/config` volumes to that UID before Caddy starts, so certificate state and `/data/access.log` remain writable by the non-root server.

The backend creates `sf_rate_limit_buckets` in `DATABASE_URL` during startup and prunes expired rows. The database role must be able to create the table/index and own it (or have a trusted RLS-bypass role), then read/write/delete its rows. RLS is enabled with no client-facing policies. All backend workers/instances must use the same PostgreSQL database; if it is unavailable, application requests fail closed with `503` (health checks remain available).

Rate-limit settings are `RATE_LIMIT_WINDOW_SECONDS` (60), `RATE_LIMIT_IP_PER_WINDOW` (120), `RATE_LIMIT_USER_PER_WINDOW` (300), `RATE_LIMIT_API_KEY_PER_WINDOW` (120), and `RATE_LIMIT_ORGANIZATION_PER_WINDOW` (1,200). Fixed windows use the PostgreSQL clock; very short bursts spanning a window boundary can exceed one window's quota.

Ordinary bodies are capped by `MAX_REQUEST_BODY_MB` (10 MB). Local ZIP requests use `MAX_UPLOAD_REQUEST_MB`, defaulting to `MAX_UPLOAD_ZIP_MB + 5 MB` (205 MB). Keep the request cap larger than the ZIP limit plus multipart overhead. The ASGI middleware spools buffered request bodies to temporary storage before route handling, so check the proxy body/read-timeout settings and available `/tmp` space when raising these limits.

The supplied Docker command disables Uvicorn proxy-header rewriting. Any alternate Uvicorn deployment must do the same, or server middleware could rewrite the peer address before the trust check. Forwarded client addresses are ignored unless the direct peer belongs to `TRUSTED_PROXY_CIDRS`; set that variable to the actual, controlled Caddy network CIDR(s) in production. With it empty, all clients behind Caddy share the proxy's IP quota. Do not expose the backend port directly or trust client-controlled networks.

### API documentation
FastAPI serves interactive docs at `/docs` on the backend URL. Use them to explore endpoints and try requests.

## Using SecureFlow in CI/CD

1. Create an API key from the dashboard.
2. Open **Dashboard → Pipeline** and copy the snippet for your CI system.
3. Call the gate from your pipeline with the key in the `X-API-Key` header. The endpoint returns a pass or fail decision that your pipeline can act on:

```
POST /api/gate/evaluate
X-API-Key: <your-api-key>
```

Export SARIF 2.1.0 from a scan to surface findings in code-scanning tools.

### Gate policy evaluation limits

The `policy_version` returned by the gate is a revision of the evaluator rules, not a versioned policy document. SecureFlow does not currently persist policy documents, exception approvals, or manual-review approvals. Request-supplied exceptions and `manual_review_approved` values are therefore ignored; a required manual review is reported as unknown and blocks enforcement.

The response separates policy evaluation from enforcement. `evaluation_status` is `pass`, `fail`, or `unknown`; `policy_passed` is nullable when required evidence is unavailable. In enforcement mode, both known violations and unknown required conditions block. In `dry_run` mode, `passed` is true and `blocked` is false so existing pipeline consumers continue, while `would_block`, `policy_passed`, and `evaluation_status` retain the policy result.

KEV, public-exposure, risk-score, and secret-scan checks require complete evidence for the applicable findings. Missing or incomplete evidence is reported as unknown and fails closed. Secret-scan coverage requires a completed scan. Risk scoring uses the existing `priority_score`; no score formula is recalculated by the gate. Organization scope is unsupported because projects are not authoritatively associated with organizations, and environment scope is unsupported because no environment data model exists. Repository scope uses the repository URL stored on the project.

## Project structure

```
secureflow/
├── backend/
│   ├── scanners/        # Scanner runners (Semgrep, Trivy, Checkov, secrets, ZAP)
│   ├── services/        # Auth, uploads, report generation, orchestration
│   ├── mappings/        # ISO/IEC 27001:2022 Annex A control mapping
│   └── ...
├── frontend/            # React + Vite dashboard
├── docker-compose.yml
└── README.md
```

## Roadmap

- Cloud deployment (Railway or a VPS)
- Additional scanners behind the existing adapter interface
- Automated end-to-end test suite in CI

## My role

I was the **lead integrator**: consolidating the scanner engines into the shared finding schema, the Supabase migration with Row Level Security, the asynchronous DAST pipeline, deduplication and the finding lifecycle, CI/CD integration (API keys, decision gate, SARIF), report generation, and Docker Compose deployment.

## Contributors

- **Shivam** ([@BourrBo](https://github.com/BourrBo)): lead integrator
- **Sujal**: SCA/Trivy module, GitHub/GitLab/Bitbucket OAuth integrations, organization and role-based access control
- **Vansh**: cross-engine deduplication design
- **Amit Kumar**: QA testing

## V2 Person 2 integration

See the [integration report](docs/P2_FINAL_INTEGRATION_REPORT.md) and [activation guide](docs/P2_ACTIVATION_GUIDE.md) before enabling the opt-in dependency graph. The original V2 archive and older P2 checkout remain separate. Supply values for the environment templates from the chosen development environment. For backend verification install both `backend/requirements.txt` and `backend/requirements-test.txt`.
#   S e c u r e f l o w - V 2  
 