# Native evidence permissions

The second audit recorded INSERT, UPDATE and DELETE for authenticated clients on public.sbom_documents and public.finding_vex. Phase 1 migration 006 applies SELECT-only owner policy and revokes client table and sequence privileges. The native bootstrap no longer restores the former mutation grant on rerun.

Both native tables use the same live parent relationship as the supported writer. Native SBOM changes require a matching owner, project and scan. Native VEX writes require the canonical finding, exact affected release, vulnerability and scope. Parent checks acquire PostgreSQL key-share locks. Existing rows are retained. Owner visibility and native VEX projection enforce the parent relationship even for previously stored data.

| Access path | Expected and tested boundary |
| --- | --- |
| Authenticated Supabase REST | Owner SELECT, empty results for another user, denied direct POST, PATCH and DELETE on both tables. |
| Supported application writer | Writes native scanner evidence and reviewed findings using the service database connection, and claims the exact owner and live record. |
| Database-level native scope | Privileged mismatched SBOM insertion is rejected. Child lifecycle operates with the existing native cascade. |
| P2 private schema | Scoped reads only where explicitly exposed. Client roles cannot issue holds, grants or publication. |
| Organization membership and organization API key | Neither gives access to another user's P2 project. Organization-level sharing requires the authoritative P4 relation. |

Native and P2 capture remain separate writes. A P2 scan's SBOM list now reports whether the exact native and P2 capture input matches or a companion is unavailable or different. Current native VEX remains version-scoped and labeled. Canonical record selection and backfill still require an owner-approved compatibility decision. [Scope and evidence](P2_SECOND_AUDIT_TEST_EVIDENCE.md) · [Remaining decisions](P2_REMAINING_EXTERNAL_BLOCKERS.md)
