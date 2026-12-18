# A8-02 timestamp precision

The original .1234561Z and .1234562Z case now selects the later revision. The parser retains the UTC datetime and significant tail digits beyond its microseconds. Comparison uses those two values, without float conversion. Whole-minute known numeric offsets are normalized for Depsentry. MAL retains the existing explicit UTC input contract. Naive, malformed, out-of-range, unknown -00:00 offsets and unsupported leap seconds remain rejected under the existing profile.

Precise UTC representation is retained through typed JSON and SQLite rows. Signal API observation provenance retains known extra precision. Regression covers equivalent trailing zeros, offset-equivalent instants, second/day transition, malformed later revisions and controlling withdrawals. Canonical UTC spelling can differ from the raw string while preserving the exact source instant.

An authenticated browser fixture exposed one additional cutoff defect during v8 verification. The signed feed's issue time and advisory revision represented the same seven-digit fractional instant. The issue time was parsed to microseconds, so MAL treated the revision as future-dated and withheld the valid match. The verified feed reader now retains the issue-time tail, and the MAL evaluator uses it for both revision and withdrawal cutoffs. The response retains the exact issue time when it carries additional precision. The data remains subject to the existing envelope, digest, validity window and authorization checks.

Four added regressions cover revisions before, at and after the exact cutoff and a later withdrawal with an offset-form issue time. Three failed on the preceding v8 candidate and all four passed after correction. The authenticated browser then displayed the valid exact release alongside licence-policy unavailability and aggregate partial coverage. [Cutoff reproduction](evidence/policy-before-cutoff.log) · [Pre-fix cases](evidence/verified-cutoff-pre-fix.log) · [Browser verification](evidence/policy-browser-enabled.log)

[RFC 3339 format](https://www.rfc-editor.org/rfc/rfc3339.html#section-5.6)
