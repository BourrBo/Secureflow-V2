# P2 operator configuration

Use the existing Phase 0 local runbook for the original stack. Use `closure-app.ps1` and [remediation rollback and verification](REMEDIATION_ROLLBACK.md) for the disposable stack. Configure connection strings and keys in the environment or the service's approved secret store. The scripts resolve local Auth and PostgreSQL values without printing credentials.

## Trusted evidence files

Each setting names one operator-controlled local JSON file. Configure its companion setting with the same name plus `_SHA256`, holding the SHA-256 of the reviewed exact file bytes. Deploy each file and its expected hash together under restricted operator control. The hash attests to the operator-approved bytes. Provider identity and authorization depend on the approved producer and how the deployment obtains its expected digest. The API accepts no file path or hash from a client.

The shared envelope requires `schema_version` equal to `1.0`, the purpose below, UTC-aware `issued_at` and `expires_at`, and a `records` array. Limit a file to 2 MiB and 5,000 records. The app rejects altered, expired, future, malformed or incorrectly scoped input. Feed age is independent of the original observation time.

| Setting | Purpose and maximum envelope age | Record fields and interpretation |
| --- | --- | --- |
| `P2_PATH_REVIEW_FEED` | `path_review` · one day | `user_id`, `project_id`, `scan_id`, exact SBOM `digest`, ordered `edge_ids`, `authorization_ref`, `receipt_ref`, `observed_at`, `expires_at`, `outcome` equal to `verified` or `contradicted`. Validation requires corroborated edges and current matching review. |
| `P2_REACHABILITY_FEED` | `reachability` · one day | `user_id`, `project_id`, `scan_id`, `finding_id`, contract `scanner`, `kind`, `engine`, `version`, `observation_ref`, `observed_at`, `completed`. Include `full_scope` where required. Use `authorization_ref` for an approved DAST review. Go call analysis requires OSV-Scanner 2.7.1, exact `module`, `package_version`, `advisory`, and the scanner `report`. Other kinds require their allowed `status` and the exact stored 64-character `finding_fingerprint`. Duplicate records for a finding are excluded. |
| `P2_GRAPH_ENVIRONMENT_FEED` | `graph_environment` · one day | Exact `user_id`, `project_id`, `scan_id`, SBOM `digest` and `asset_id` plus `name`, `reference` and `observed_at`. The operator supplies `P2_GRAPH_ENVIRONMENT_FEED_SHA256`. Stale, out-of-scope and ambiguous asset records do not populate the environment filter. |
| `P2_ASSET_OBSERVATION_FEED` | `asset_observations` · one day | `user_id`, `project_id`, `scan_id`, SBOM `digest`, `engine` equal to `Checkov`, and a native `report` object or array of framework results. A resource requires `repo_file_path` relative to the source and a stable `resource` address. Run a scoped rebuild to persist the resulting detached observations. |
| `P2_SIGNALS_SNAPSHOT` | `curated_signals` · 30 days | Reviewed records for supported categories such as typosquats and abandonment. Each has `kind`, versioned `product` PURL, `source_url`, `observed_at`, and `evidence`. Configure the category's authorized host through `P2_SIGNALS_TRUSTED_HOSTS`. An expired observation cannot yield a current signal. |
| `P2_OSV_MALICIOUS_SNAPSHOT` | `osv_malicious` · 30 days | Reviewed OSV MAL advisory records. Only unwithdrawn records covering the exact release or a supported SEMVER interval produce malicious-package signals. |
| `P2_LICENSE_POLICY` | `license_policy` · 30 days | Exactly one record with an approved `source_url`, `observed_at`, and SPDX `denied_ids`. The source host must be configured for `license_policy`. |

Set `P2_SIGNALS_ENABLED=true` for the signals route. If an enabled signals source is invalid, the route returns HTTP 503. Missing reachability or path sources retain passive or potential states. The source file examples and exact status rules are in `backend/p2/phase04/{native_evidence,receipts}.py` and the Phase 4/7 fixtures. A digest pin alone grants no right to publish under a CSAF organization.

## VEX workflow

1. A user session with project access may append local VEX reviews or import supported OpenVEX artifacts when enabled. Original archive bytes and source digest are kept by the evidence root.
2. `GET /{digest}/vex` returns the first page. Use `before_id=next_before_id` to walk older pages. OpenVEX export has the reviewer as author and carries `X-SecureFlow-VEX-State: draft`.
3. `POST /{digest}/vex/{review_id}/publication` requires the exact-scope `PublisherAuthority` grant. A deployment requires named publisher configuration and an approved application dependency binding for that authority. Default configuration supplies no authority.
4. CSAF export requires a recorded publication for that review. The export uses the stored publisher and approval time and can carry `X-SecureFlow-VEX-Source-SHA256`. Protect the approved records and include them in retention and rollback review.

No P2 route executes a repository for reachability or performs live endpoint validation. Authoritative analyzer output and reviewer documentation enter through approved upstream systems.
