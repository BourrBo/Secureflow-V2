# Phase 1 rollback

Disable P2 runtime capture and migrate back only after preserving necessary evidence. Phase 2 depends on the stored SBOMs. After its schema is rolled back, drop `sf_p2.vex_reviews`, then `sf_p2.sbom_documents`, then the empty `sf_p2` schema in the authorized database. Revert the Phase 1 scanner hooks and registration in the integration manifest.

See the [integration manifest](../P2_INTEGRATION_MANIFEST.md) for ownership and shared registrations.

For the OpenVEX import increment, disable `P2_VEX_IMPORT_ENABLED` first. Preserve the authorized source archive if needed. The [down migration](rollback/002_openvex_import.down.sql) removes the source table and leaves normalized reviewer decisions. Run it before the original Phase 1 rollback when applicable.
