# Phase 6 rollback guide

For a reversible operational stop, turn off the existing `P2_SIGNALS_ENABLED` flag in the authorized local deployment and restart only its dedicated API. The existing P2 context switch remains default disabled. Keep the existing environment under the environment owner's control.

For source-only rollback, retire the offending configured path and pin pair. Restore the last approved compatible policy and observation pair under the source approval procedure. Check expiry and authority before use. Archive retired revisions by hash under the approved retention policy. A newly generated rollback file needs its own approval and exact digest.

For code rollback, extract the verified Phase 5 ZIP into a fresh directory and verify its SHA-256. Compare each path with the Phase 6 register. Restore only the affected Phase 6-owned changes after preserving independent work. Phase 6 introduces no database schema or migration. Continue using the Phase 2 recovery procedures where graph storage recovery is required.

[Changed files](PHASE_6_CHANGED_FILES.csv) · [Source approval](PHASE_6_SOURCE_APPROVAL_GUIDE.md)
