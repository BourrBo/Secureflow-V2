# SBOM verification

Native CycloneDX 1.7 validation of a synthetic scan passed the public schema with versioned packages, explicit dependency relationships and shared input hash. Strict CycloneDX 1.5 and 1.6 import/round-trip passed using the pinned Python library. The sufficient scope for a dependency path is the scanner's explicit relationships or imported BOM graph. Neither flow infers an undeclared edge from package name or presence.

| Control           | Verified outcome                                                                                                                               |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Scope             | Real local owner/project/scan authorization and scoped persistence. Native direct client mutations remained denied.                            |
| Format and parser | Versioned PURLs and package versions retained. Native schema and both supported customer import versions passed.                               |
| Topology          | Direct/indirect relationship labels and transitive chains use explicit source IDs and stored edges. Partial/missing inventory remains visible. |
| Repeat            | Existing pinned public fixture and new loopback fixture retained digest attribution across scans.                                              |
| Retention         | Existing physical deletion and atomic hold regressions passed. Imported evidence and reviews retain their author and scan scope.               |
| Idempotency       | Digest-keyed capture/import remains in the same store. Existing exact-input OpenVEX retry behavior passed.                                     |

The new requested-image metadata travels through the established P2 evidence record. Native evidence and prior records were preserved. [Validator outputs](PHASE_1_PUBLIC_VALIDATOR_RESULTS.md) · [Security tests](PHASE_1_SECURITY_REGRESSION_REPORT.md)
