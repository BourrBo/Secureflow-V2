# Shared file ownership

Person 2 owns `backend/p2/phase03` and the Phase 3 component, tests and documentation. The README names Shivam as lead integrator. No individually named owner or approval was found for the protected native Attack Paths page, shared dashboard navigation, connector, frontend client, route registration, shared migration order or CI. Their checkpoint files were verified byte-for-byte.

| Boundary                                                              | Required review                                                                                               |
| --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Native `/api/attack-paths`, its service, native dashboard and routing | V2 integrator and native Attack Paths product owner.                                                          |
| P2 Dependency graph registration and shared navigation                | V2 integrator and frontend owners. The existing route loads the updated P2 component without a wiring change. |
| Finding identity, versioned score, risk factors, KEV freshness        | P1 contract and data owner, with scope parity replay.                                                         |
| Endpoint inventory, endpoint identity and provenance                  | P3 producer. Supply scoped accepted observations through the agreed contract.                                 |
| Organization membership and completed validation                      | P4/platform owner and approved evidence reviewer. No sandbox or tenancy implementation in this phase.         |

The [proposed native wording patch](pending-native-attack-path-wording.patch) uses the roadmap's “Potential Lead” label on the protected native view. It is an exact one-line proposal for review. The protected runtime implements its existing “Potential path” label. Review applies to the wording and current screenshots before any shared change.
