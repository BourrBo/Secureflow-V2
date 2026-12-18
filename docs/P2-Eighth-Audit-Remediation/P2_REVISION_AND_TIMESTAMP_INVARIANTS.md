# Revision and timestamp invariants

- Validate provenance, identity, metadata and usable selectors before selecting authoritative evidence.
- Order UTC instant and fractional tail lexicographically, with trailing zeroes insignificant.
- Use the exact issue time of a verified text envelope when testing a MAL revision or withdrawal cutoff. Equivalent offsets preserve the cutoff instant. Existing datetime-only callers continue to use their microsecond-resolution timestamps.
- Preserve raw schema validity, controlling withdrawals, material differences and explicit uncertainty.
- Use semantic equality only within a proven comparator and package scope. Preserve consumer-specific differences in exact identity and unsupported schema.
- Retain older eligible evidence through malformed ineligible replacements under the existing contracts. Never allow a failed rebuild to replace an approved artifact.

[Precision contract](A8_02_TIMESTAMP_PRECISION_VERIFICATION.md) · [Selector contract](P2_SEMANTIC_RANGE_EQUIVALENCE_CONTRACT.md)
