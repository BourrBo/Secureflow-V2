# Remaining external blockers

| Owner | Required evidence or decision |
| --- | --- |
| Database and release owners | Deployed schema and migration ledger, scoped runtime privileges, approved history disposition, operational backup/restore and tested rollout. |
| P4 tenancy | Authoritative organization-to-project and scan relationships, sharing and transfer policy, role lifecycle and tenant isolation. Current P2 scope is the recorded user. |
| Publisher authority owner | Approval of the operator role and grant issuance policy, withdrawal and namespace rotation workflow, historical retention and tenant policy. |
| P1 risk owner | Reviewed upstream and downstream contract for persisted score version, KEV and scoped reachability inputs. |
| P3 endpoint and P4 sandbox owners | Authoritative endpoint inventory and approved completed evidence producers. Provide scoped authorization and an approved isolated validation environment. |
| Registry owner | Real, authorized private registry session, provider metadata and manifest/digest equivalence. |
| Integration and data owners | Canonical native/P2 evidence decision, consumer backward compatibility and migration of held or published history. |
| Feed and release owners | Approved operational signal and advisory refresh sources, meaningful graph SLO, hosted CI enforcement, reviewed historical UI acceptance, and independent release review. |

## Local limitations

Depsentry evaluates explicit releases, supported OSV SEMVER ranges and OSV ECOSYSTEM release events in Maven, NuGet, RubyGems and Composer. Git ancestry and non-concrete release inputs remain outside that input profile and are reported as partial coverage. The frozen corpus measures agreement on its sample. Trivy remains the default. [Native range scope](P2_DEPSENTRY_NATIVE_RANGE_CLOSURE.md)

No production consumer or upstream authority was exercised. The third independent audit remains the decision gate for local closure. [Closure matrix](P2_FINAL_REQUIREMENT_CLOSURE_MATRIX.md)
