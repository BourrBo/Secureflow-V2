# Phase 3 rollback

Disable `VITE_P2_CONTEXT_ENABLED` and remove the Phase 3 router registration when retiring the view. Remove the TanStack connector and regenerate its route tree. Phase 2 owns the stored projection and database rollback.

See the [integration manifest](../P2_INTEGRATION_MANIFEST.md) for ownership and shared registrations.
