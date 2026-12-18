# Isolated Supabase development

The local environment uses Rancher Desktop's Docker engine, Supabase CLI 3.5.0 and PostgreSQL 17.12. The stack publishes Auth/API on `127.0.0.1:54321`, PostgreSQL on `127.0.0.1:54322`, and Studio on `127.0.0.1:54323`. The SecureFlow backend and frontend listen on `127.0.0.1:8000` and `127.0.0.1:5173`.

## Bootstrap

Use the following in PowerShell from the SecureFlow project root. These commands use a disposable folder whose final component is `secureflow-p2-local`. The setup never needs a Supabase account or platform login.

```powershell
$tools = Join-Path $env:TEMP 'secureflow-p2-dev'
$work = Join-Path $tools 'secureflow-p2-local'
New-Item -ItemType Directory -Force -Path $work | Out-Null
rdctl start
docker info --format '{{.ServerVersion}}'
npm.cmd install --prefix $tools supabase@3.5.0
$cli = Join-Path $tools 'node_modules/.bin/supabase.cmd'
& $cli --workdir $work init
$config = Join-Path $work 'supabase/config.jsonc'
$content = Get-Content -LiteralPath $config -Raw
$content = $content.Replace('"site_url": "http://127.0.0.1:3000"', '"site_url": "http://127.0.0.1:5173"')
$content = $content.Replace('"additional_redirect_urls": ["https://127.0.0.1:3000"]', '"additional_redirect_urls": ["http://127.0.0.1:5173"]')
Set-Content -LiteralPath $config -Value $content -Encoding utf8 -NoNewline
docker network create --driver bridge --opt 'com.docker.network.bridge.host_binding_ipv4=127.0.0.1' secureflow-p2-loopback
& $cli --workdir $work start --network-id secureflow-p2-loopback -x vector,logflare *> $null
if ($LASTEXITCODE -ne 0) { throw 'Local Supabase could not start.' }

python -m venv (Join-Path $tools 'python')
$python = Join-Path $tools 'python/Scripts/python.exe'
& $python -m pip install -r backend/requirements.txt pytest ruff
npm.cmd ci --prefix secureflow
$runner = 'secureflow/P2-Context-and-Supply-Chain/Phase-0 (Ground Truth and Safety Net)/local/supabase-dev.ps1'
& $runner -WorkDir $work -SupabaseCli $cli -Python $python -Mode schema
& $runner -WorkDir $work -SupabaseCli $cli -Python $python -Mode test
& $runner -WorkDir $work -SupabaseCli $cli -Python $python -Mode export
```

Apply `schema` once to an empty disposable stack. It installs the provisional core and ancillary DDL and then runs the isolated P2 migrations in phase/file order. The application initializes its existing integrations tables through its normal startup. For a raw disposable PostgreSQL database, apply `postgres_auth_stub.sql` before the two provisional SQL files. The stub supports database-side permission tests only. Run the full Supabase variant to exercise actual Auth, JWT verification and HTTP routes.

The Rancher Desktop Windows configuration does not expose Docker over an unauthenticated TCP port. The Supabase Vector container used that endpoint and failed to start. The local command excludes Vector and Logflare. PostgreSQL, Auth, the API gateway, PostgREST, Storage and Studio run on the local stack.

In separate terminals, use the same runner arguments with `-Mode backend` and `-Mode frontend`. The runner gets runtime values from the local CLI without echoing them. It verifies the expected loopback ports and overrides the app's database, backend auth and Vite configuration for the child process. The `test` mode creates two synthetic Auth users per integration test and removes them afterward. The application can also create a new test account in the UI using the local mail viewer.

For the full scanner integration smoke test, install checksum-verified Trivy 0.73.0 under `$tools/trivy-release`, pull a public fixture image, and initialize the disposable scanner cache.

```powershell
docker pull alpine:3.20
$env:P2_LOCAL_TRIVY_IMAGE = docker image inspect alpine:3.20 --format '{{index .RepoDigests 0}}'
$env:TRIVY_IMAGE_SRC = 'docker'
$env:TRIVY_SKIP_DB_UPDATE = 'true'
$env:TRIVY_SKIP_JAVA_DB_UPDATE = 'true'
$env:TRIVY_DISABLE_TELEMETRY = 'true'
& "$tools/trivy-release/trivy.exe" image --cache-dir "$work/trivy-cache" --download-db-only --disable-telemetry
& $runner -WorkDir $work -SupabaseCli $cli -Python $python -Mode test
```

The existing runtime expects `DATABASE_URL`, `INTEGRATIONS_DATABASE_URL`, `SUPABASE_URL` and `SUPABASE_ANON_KEY`. The UI reads `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY` and `VITE_API_URL`. `P2_CONTEXT_ENABLED` enables P2 API and scanner capture. `VITE_P2_CONTEXT_ENABLED` enables dashboard navigation. The service-role credential stays inside the integration-test process.

## Schema provenance

| Category | Evidence |
| --- | --- |
| Verified directly in existing source | `backend/services/db_service.py` queries `projects`, `scans`, `findings`, `api_keys` and `gate_runs` and names columns in its reads and writes. The checked-in dedup migration documents its own extension fields. `backend/integrations/store.py` defines its own `sf_*` tables. |
| Provisional local choices | `provisional_core.sql` and `provisional_auxiliary.sql` choose compatible SQL types, identity columns, constraints, indexes, grants and test policies for the missing original core DDL. They are test scaffolding. |
| Verified in the local database | Supabase supplied real `auth.users` and `auth.uid()`. PostgreSQL applied the provisional fixtures and the P2 migration files. HTTP and SQL isolation tests exercised the local grants and RLS with synthetic accounts. |
| Unverified | Original deployed SecureFlow constraints, column types, indexes, grants, RLS policies, migration history and organizational tenancy. |

The [schema-only export](LOCAL_SCHEMA_EXPORT.sql) comes from local PostgreSQL. It covers `public` and `sf_p2`, omitting rows, owners and grants. Keep it as a reference. Use the authored migrations and provisioning scripts to reproduce the permissions.

The Supabase stop command for the disposable project is `supabase --workdir <local-workdir> stop`. The local CLI and application run independently of hosted resources.

[Supabase local setup](https://supabase.com/docs/guides/local-development)
