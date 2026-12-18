# Second audit remediation report

**December 4, 2026 · implementation assessment for a third independent audit**

The existing integrated project and eight-phase structure were retained. The previously audited ZIP and its byte-identical backup use SHA-256 437F6E0FF2B1D01740AE1C53C929531905B5680AF336BFCE0D4063F48086E192. Both P2 activation defaults remain disabled.

## Changes

- **Evidence authorization.** Removed authenticated native evidence mutations. PostgreSQL checks native scope and the affected finding/version on writes. Application readers filter historical misbinding and native VEX identifies its review authority. P2 evidence reports companion capture status using the full scanner input hash.
- **Publisher lifecycle.** Private exact-review grants have an effective window and irreversible revocation. PostgreSQL rechecks and locks the grant when inserting the final approval. Namespace rotation, withdrawal, repeated issuance and historical retrieval have distinct behavior.
- **Repeat scanning.** Scoped canonical lookup by fingerprint prevents two packages with a shared scanner CVE identifier from inheriting the same canonical record. The original live Trivy test verifies complete repeat responses against stored canonical IDs plus stable scanner-content and distinct full-input digests.
- **Graph and reachability.** A rebuild claims admission before file and projection work, uses a shared deadline, and bounds component and relationship work even when input repeats. P2 correlations enrich the legacy view only with owner-scoped evidence. Environment observations and non-Go receipts require pinned and scoped inputs. Inconclusive states retain their meaning.
- **Offline feeds.** Enforced current-time age for curated observations, ordered OSV revisions and respected withdrawals. The approved Depsentry snapshot is bounded, hash-checked and age-checked. Coverage metadata records unsupported advisory ranges for new snapshots and marks legacy snapshots as untracked.
- **Verification.** Parameterized local test and browser coordinates, added assertions and a hosted live checking workflow, and retained the inherited Windows and formatting outcomes.

## Local verdict

The remediated package is suitable for re-audit. The implementation assessment closes the local remediation portions of all 12 first-audit findings. Six of the seven second-audit findings are locally addressed. S06 retains the owner decision on canonical native/P2 records. 12 of 13 nonoptional task slices have no other material local gap in this assessment. N2.6 still has unsupported ecosystem-native intervals. Full roadmap acceptance remains 0/14 and production controls remain 0/6.

[Acceptance matrix](P2_FINAL_REQUIREMENT_CLOSURE_MATRIX.md) · [Regression results](P2_SECOND_AUDIT_TEST_EVIDENCE.md) · [Changed files](P2_CHANGED_FILES.csv) · [External blockers](P2_REMAINING_EXTERNAL_BLOCKERS.md)
