# Security regression

- Exact-byte approvals reject tampered or expired envelopes. The request only selects an authorized SBOM; source paths and pins come from server configuration.
- Structured observations are bounded and validate publisher, role, scope, timestamp and attribution. Malformed rows cannot introduce raw fields, and the evaluator has no package install, code execution or outbound lookup path.
- Current candidate labels remain distinct from MAL confirmations and reviewed outcomes. Unavailable, inactive, conflicting and unsupported evidence does not establish safety.
- Full regression reconciles 12 historical finding cases, 180 original backend IDs and 152 original P2 IDs. The P2-001 recovery replay checks rollback, reconstruction and direct client access controls.
- Default-disabled context and signal configuration, audit archives, migration ordering, Phase 1 publication, held-evidence and deletion controls are preserved.

[Feed checks](PHASE_6_FEED_INTEGRITY_AND_SECURITY.md) · [Regression evidence](PHASE_6_REGRESSION_RESULTS.md)
