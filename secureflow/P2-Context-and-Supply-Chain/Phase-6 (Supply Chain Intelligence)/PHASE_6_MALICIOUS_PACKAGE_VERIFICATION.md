# Malicious-package verification

The existing MAL path evaluates approved offline metadata using OSV's package identity and affected release structures. Exact version matches take precedence. Supported SEMVER paths and the existing Phase 5 native engine handle eligible intervals. The evaluator deduplicates by advisory ID and newest modification timestamp. A withdrawal wins at equal timestamp and conflicting equal-time active records are withheld. The snapshot must be current and pinned, including when an older active advisory remains in the current revision.

22 synthetic evaluations passed, with 12 authoritative matches and 10 withheld. Coverage includes six ecosystems, exact versions, unaffected releases, cross-ecosystem names, withdrawal, duplicate/conflicting metadata and unsupported input. The Phase 5 public OSV comparison is an independent preserved regression for the matcher. It does not establish Phase 6 public malicious-package validity.

[Corpus](PHASE_6_VERIFICATION_CORPUS.csv) · [OSV schema](https://ossf.github.io/osv-schema/)
