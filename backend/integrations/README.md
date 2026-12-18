# SecureFlow integrations service

This package is deliberately isolated from the existing SecureFlow backend.
It does not import, modify, or route through the legacy scan implementation.

Run it separately:

```powershell
pip install -r backend/integrations/requirements.txt
$env:INTEGRATIONS_DATABASE_URL = $env:DATABASE_URL
$env:SECRET_STORE_KEYRING = '{"key-2026-01":"<base64 Fernet key>"}'
$env:SECRET_STORE_ACTIVE_KEY_ID = 'key-2026-01'
uvicorn integrations.app:app --app-dir backend --port 8010
```

Required environment values: `SUPABASE_URL`, `SUPABASE_ANON_KEY`,
`INTEGRATIONS_DATABASE_URL` (or `DATABASE_URL`), and a persistent SecretStore
key. `SECRET_STORE_KEYRING` is a JSON object mapping stable key IDs to Fernet
keys, and `SECRET_STORE_ACTIVE_KEY_ID` selects the key for new encryption.
Provision keys once with the maintained `cryptography` Fernet implementation
(`Fernet.generate_key().decode()`), then keep them in the deployment secret
manager. The application never generates keys. Never put real key material in
source control or database backups.

When `APP_ENV=production`, PostgreSQL connections made by the core service,
integrations service, and checked-in migration command require libpq
`sslmode=verify-full`. A weaker `sslmode` in a connection URI is rejected.
libpq validates the database certificate chain and hostname; for a private
CA, mount the CA PEM read-only and set `PGSSLROOTCERT` or the standard
`sslrootcert` connection option. Local development keeps the driver defaults.
Use HTTPS for production `SUPABASE_URL`, `GITLAB_URL`, OAuth callback URLs,
and `INTEGRATIONS_FRONTEND_URL`; production configuration rejects plaintext
HTTP and embedded URL credentials.

The shared `SecretStore` interface in `backend/services/secret_store.py`
derives separate encryption keys for each organization and integration
provider. Ciphertexts include a format version and key ID. Keep old key IDs in
the configured keyring while ciphertexts still use them.

### Existing-key compatibility and rotation

`INTEGRATIONS_ENCRYPTION_KEY` is supported only as the legacy Fernet key for
existing raw Fernet ciphertexts. New deployments should configure the keyring.
For an existing deployment, provide the new keyring and active ID while
retaining the old `INTEGRATIONS_ENCRYPTION_KEY`, deploy the new application
without mixed old-version workers, and run from the `backend` directory:

```powershell
python scripts/rewrap_integration_secrets.py
```

The command locks integration rows and rewraps legacy or non-active-key
ciphertexts in one database transaction. A decryption/configuration failure
aborts and rolls back the transaction; it prints only the number of records
rewrapped. Legacy raw Fernet values do not authenticate their organization or
provider context until rewrapped, so treat migration as a required security
step, not just a key-rotation convenience. Verify the result before removing
the legacy key. For subsequent
rotation, add the new key to the ring, change the active key ID, run the same
rewrap command, then remove old keys only after all stored ciphertexts have
been rewrapped and recovery procedures are confirmed.
If an earlier deployment wrote versioned ciphertext using the legacy-only
fallback, include that same root key in the keyring under the `legacy` ID as
well as retaining `INTEGRATIONS_ENCRYPTION_KEY` for any remaining raw values.

This is not a mixed-version rolling-deployment format: older application
versions cannot read the new versioned ciphertext. Drain old workers before
new versions write secrets, and retain encrypted database backups and all
required decryption keys according to the recovery policy.

In production this service is mounted at `/integrations` inside the main
SecureFlow backend (`backend/main.py`) rather than run as the separate
process shown above — same process/port, still fully isolated tables. Set
`INTEGRATIONS_FRONTEND_URL` (the dashboard's origin, e.g.
`https://app.example.com`) so the GitHub/GitLab OAuth callbacks redirect
the browser back to `{INTEGRATIONS_FRONTEND_URL}/dashboard/integrations`
instead of returning raw JSON. Without it, callbacks just return JSON,
which is still fine for calling the API directly.

GitHub OAuth also needs `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, and
`GITHUB_REDIRECT_URI`. The callback exchanges an OAuth code, stores the
token encrypted, and returns only connection metadata.GitLab OAuth needs `GITLAB_CLIENT_ID`, `GITLAB_CLIENT_SECRET`, and
`GITLAB_REDIRECT_URI`. It targets gitlab.com by default; set `GITLAB_URL`
to point at a self-hosted instance instead. Production self-hosted GitLab
must use HTTPS with a certificate trusted by the backend. The flow is identical to
GitHub's, just under the `/gitlab/...` paths:

1. `GET /gitlab/authorize?organization_id=...` → send the browser to `authorize_url`.
2. `GET /gitlab/callback` verifies the one-time OAuth state, exchanges the code, and stores the token encrypted.
3. `GET /organizations/{organization_id}/integrations/{integration_id}/gitlab/repositories` lists accessible projects; `PUT .../gitlab/repository` saves a verified selection (`full_name` = GitLab's `namespace/path`).

Bitbucket is intentionally not exposed yet.

GitHub flow:

1. An authorized organization member calls `GET /github/authorize?organization_id=...`
   with their SecureFlow bearer token, then sends the browser to `authorize_url`.
2. Configure `GITHUB_REDIRECT_URI` as this service's `GET /github/callback` URL.
   The callback verifies a one-time, 10-minute OAuth state before exchanging the
   code; it stores the resulting token only in encrypted form.
3. List accessible repositories at
   `GET /organizations/{organization_id}/integrations/{integration_id}/github/repositories`
   and save a verified selection with `PUT .../github/repository`.

Repository selection is stored as connection metadata only. Scanning a
selected repository is a separate, explicit step:
`POST .../integrations/{integration_id}/github/scan` (or `.../gitlab/scan`)
clones it with the stored OAuth token — safe for private repos — runs the
same SAST (Semgrep), SCA (Trivy), and secret-detection scanners the legacy
routes use, and persists findings through the existing pipeline. The token
is embedded in the git URL only for the lifetime of that one `git clone`
subprocess call and is never logged.

## Container registries

Supported providers: Docker Hub, Amazon ECR, GHCR. Each requires provider-
specific credentials in the `POST /organizations/{organization_id}/registries`
body:

| provider   | credential fields                                   |
|------------|------------------------------------------------------|
| `dockerhub`| `username`, `password` (a Docker Hub PAT is recommended) |
| `ghcr`     | `username`, `token` (a GitHub PAT with `read:packages`)  |
| `ecr`      | `access_key_id`, `secret_access_key`, `region`        |

Credentials are verified against the real provider (Docker Hub login,
`GET /user` on GitHub, or STS `GetCallerIdentity` on AWS) before anything is
persisted — a registry is never marked "connected" on unverified input. Only
the encrypted blob is stored; responses never echo credentials back.

Flow:

1. `POST .../registries` — connect + validate credentials.
2. `GET .../integrations/{id}/registries/images` — list repositories/packages.
3. `GET .../integrations/{id}/registries/images/{repository}/tags` — list tags for one image.
4. `PUT .../integrations/{id}/registries/image` — save the selected `repository` + `reference_prefix` + `tag`.
5. `POST .../integrations/{id}/registries/scan` — pull and scan only the previously selected image and tag with Trivy. Request overrides must match that selection. Short-lived env-var credentials are handed only to that subprocess call, and findings are persisted through the existing project/scan/findings pipeline.
6. `DELETE .../integrations/{id}` — disconnect/revoke, same as any other integration.

Unlike the GitHub repository flow, registry image scanning *does* call into
the legacy scanning pipeline (`scanners/container_runner.py`,
`parsers/container_parser.py`, `services/db_service.py`) — there's no
meaningful way to "scan an image" without it, and doing so doesn't require
touching or duplicating that code. `run_container_scan` gained an optional
`env` parameter for this; callers that don't pass it are unaffected.

ECR support requires `boto3` (see `requirements.txt`).
