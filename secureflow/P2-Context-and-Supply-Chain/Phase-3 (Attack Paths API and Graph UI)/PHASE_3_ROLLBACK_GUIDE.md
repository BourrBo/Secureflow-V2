# Phase 3 rollback and recovery

The recovery ZIP captured the eligible working tree before Phase 3. Its SHA-256 is in the intake receipt. Use the verified Phase 2 checkpoint to restore a Phase 2 candidate in a separate directory, confirm its digest, and replay targeted verification. The Phase 3 changed-file register identifies the exact Phase 2 runtime and documentation restore set. Snapshot-aware browser and API consumers should roll back together if changing deployed versions.

The opt-in switches remain default-disabled. Deployment operators can disable the opt-in feature using the existing switches and normal restart procedure. Shared route removal is an integrator change. Phase 3 has no migration or recovery revision; use the unchanged Phase 2 guarded graph recovery if graph data needs separately authorized restoration. [Baseline receipt](PHASE_3_EVIDENCE/baseline-inventory.json)
