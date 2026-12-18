# Rollback guide

Verify the immutable Phase 7 and v5 archive hashes. Extract both into separate clean directories. The existing source can be restored by owner-reviewed filesystem replacement only for files changed in the v5 register, after preserving independent work. The prechange recovery ZIP contains the verified baseline plus retained historical workspace-only receipts. There is no v5 migration to undo.

Existing synthetic fixtures can be safely reprovisioned in disposable local resources under the prior runbooks. Production and pre-existing data, volumes and deployment settings require separate owner-controlled rollback. Keep P2 flags off when preparing a review. The pending Phase 1 candidate is inert until the shared owners approve application.

[Changed files](P2_CHANGED_FILES.csv)
