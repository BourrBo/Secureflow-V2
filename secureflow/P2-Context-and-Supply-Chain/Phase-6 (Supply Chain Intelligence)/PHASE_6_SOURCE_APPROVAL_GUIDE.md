# Source approval guide

Approve the source separately from the observation envelope. Record legal publisher, evidence role, allowed host/path, permitted data fields, ecosystem and account coverage, freshness target, redistribution basis, contact, withdrawal procedure and operational owner. A public page can supply attribution without granting collection or redistribution rights. The restricted recommendation role also requires a data-owner privacy decision and exact scope.

Use a local operator-controlled directory under appropriate ACLs. Review both files before computing their SHA-256. Publish immutable bytes and roll out each path and matching pin together. Keep older permitted revisions by digest for traceability. Reapproval is required whenever bytes or authority rules change. Confirm coverage in a disposable test environment before enabling for any reader.

| Environment variable                                                    | Contents                                                                                                          |
| ----------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `P2_CONTEXT_ENABLED`                                                    | Existing backend context feature switch. Enable only in the controlled environment.                               |
| `VITE_P2_CONTEXT_ENABLED`                                               | Existing frontend build/runtime feature switch. Rebuild for enabled mode.                                         |
| `P2_SIGNALS_ENABLED`                                                    | Existing route switch, default disabled.                                                                          |
| `P2_SIGNAL_SOURCE_POLICY` and `P2_SIGNAL_SOURCE_POLICY_SHA256`          | Local policy envelope and its independent exact-byte SHA-256.                                                     |
| `P2_SIGNAL_OBSERVATIONS` and `P2_SIGNAL_OBSERVATIONS_SHA256`            | Local observation envelope and its independent exact-byte SHA-256.                                                |
| `P2_SIGNALS_SNAPSHOT`, `P2_OSV_MALICIOUS_SNAPSHOT`, `P2_LICENSE_POLICY` | Optional existing feed paths. Each requires its own `_SHA256` and contains its existing purpose.                  |
| `P2_SIGNALS_TRUSTED_HOSTS`                                              | Existing host allowlist JSON for curated and SPDX feeds. OSV MAL links derive from the validated record identity. |

The envelope requires schema version `1.0`, the exact purpose, timezone-aware `issued_at` and `expires_at`, and `records`. Use `signal_source_policy` for the one policy record and `signal_observations` for typed observations. The test fixture illustrates each structured shape and historical anchors. Recompute current times and hashes for authorized disposable activation. Treat fixture names and examples as test-only.

[Source register](PHASE_6_SOURCE_AND_FEED_REGISTER.csv) · [Synthetic fixture](fixtures/synthetic-corpus.json)
