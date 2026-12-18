# Feed integrity and source security

The shared pinned-envelope reader caps files at 2 MiB and 5,000 records, verifies SHA-256 over exact bytes, rejects incompatible purpose/schema and enforces the envelope's maximum 30-day validity. The observation policy pins a separate publisher role, exact HTTPS host or explicit 443, path prefix and observation window of 1 to 720 hours. The producer rejects future records, malformed fields, credential-bearing URLs, alternate ports, queries and fragments, unsafe path syntax and unapproved attributions. Source and observation timestamps must precede envelope issue. Approval uses deployment-side paths and pins.

A permitted source row is a structured input. The response omits raw rows, maintainer and repository hashes, private recommendation scope and configuration paths. Production source owners must review feed contents before pinning. A bad digest or expired envelope cannot serve its records. Malformed observation rows are withheld and reflected in partial coverage while independently valid rows remain usable. The existing three legacy inputs retain a grouped channel; corruption with a healthy producer channel is exposed as legacy unavailable.

The evaluator performs no fetch or outbound request. TLS certificate verification, redirect policy, remote response limits, SSRF, timeouts, retries and rate limiting are pending only for a separately authorized acquisition service. Use the verified operator-import path today.

[Offline verification](PHASE_6_OFFLINE_OPERATION_EVIDENCE.md) · [Route authorization](PHASE_6_TENANT_ISOLATION_REPORT.md)
