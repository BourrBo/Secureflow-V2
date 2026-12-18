# Tenant and project isolation

The local Auth matrix exercised all 15 implemented P2 method/path pairs in 18 cases, including export variants and lazy expansion. Anonymous requests were denied, unrelated user requests returned 404, and the disabled context returned 404 for signed-in requests while host health and projects stayed available. An owning user can open another project they own. Graph and legacy reads in the empty other project returned no graph/evidence from the original one; explicitly scoped evidence and attacks returned 404.

The Phase 1 and migrated Phase 7 tests exercise publisher-grant expiry/revocation, held evidence and deleted references. PostgreSQL role and RLS checks rejected cross-owner data and unauthorized direct writes. Owner reads are limited to granted rows. The recovery drill exercised scoped reads and directly asserted write denial after reconstruction.

The fixture models ownership and project scope using synthetic accounts. Authoritative organization membership, account transfer, revocation and deployed-role equivalence need P4 and the database owner.

[Matrix](PHASE_7_ROUTE_AUTHORIZATION_MATRIX.csv) · [Recovery drill](PHASE_7_EVIDENCE/recovery.log)
