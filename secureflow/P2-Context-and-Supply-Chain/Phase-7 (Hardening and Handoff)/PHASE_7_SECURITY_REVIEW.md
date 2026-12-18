# Defensive security review

The review covered session authentication, owner/project/scan predicates, RLS, direct roles, graph work budgets, evidence readers and mutation, schema and upload limits, retention, publisher grants, receipt trust, approved source handling, advisory expiry, archive integrity and sanitized errors. Scope was limited to the staged application and explicitly disposable Auth/PostgreSQL. Findings and regression artifacts use inert synthetic metadata.

Two P2-owned input-handling findings were reproduced against the Phase 6 bytes and corrected. The MAL evaluator now excludes post-issue observations before choosing a revision, and malformed ecosystem fields cannot interrupt eligible sibling records. Genuine current withdrawal still applies. No new access privilege, API route, publisher right or dependency was added.

Application ownership checks precede protected evidence access. Source paths, digests and approval are server-managed. Phase 6 evaluates approved local bytes without web retrieval. Network policy and live feed review remain platform/owner responsibilities. Project tenancy evidence is real local owner scope; deployed membership/revocation is outstanding.

[Security findings](PHASE_7_SECURITY_FINDINGS_REGISTER.csv) · [Live route matrix](PHASE_7_ROUTE_AUTHORIZATION_MATRIX.csv) · [Owner register](PHASE_7_EXTERNAL_DEPENDENCIES_AND_OWNERS.md)
