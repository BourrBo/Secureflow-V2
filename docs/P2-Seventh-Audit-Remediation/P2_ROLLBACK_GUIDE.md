# Rollback and recovery

Keep the approved v6 archive, handoff, existing snapshot and recorded approval digest. Disable the P2 advisory comparison and signal flags if scope must be paused. Restore the last approved application and its matching snapshot pins under the existing rollback procedure. New SQLite snapshots publish to a new file and require their own digest and freshness approval. A failed rebuild retains the previous reviewed artifact. There are no v7 migrations. Existing P2-001 graph recovery instructions and backup checks remain the supported graph rollback path.

The pre-edit baseline manifest and SHA identify all 1,193 original source and evidence files. Revert only files named in the v7 change register when using the filesystem checkpoint. Preserve original SBOM, finding and database data.
