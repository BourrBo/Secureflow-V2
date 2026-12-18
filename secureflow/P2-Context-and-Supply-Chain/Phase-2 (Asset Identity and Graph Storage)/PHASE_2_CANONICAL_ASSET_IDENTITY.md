# Canonical asset identity verification

The canonical constructors are unchanged. Phase 2 adds nine checks of repeated construction and distinctions across ecosystem, version, repository, revision, image digest, method, service, IaC project and owner. Same public content can share a stable owner-scoped asset ID across eligible rescans and snapshots. Project, owner, scan and document keys separately confine records and reads. Owner namespaces and project-qualified IaC/application scopes protect local boundaries.

| Asset        | Inputs checked                                                                                                                                                            |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Repository   | Normalized host/path plus complete commit. Same short name in different repositories and different commit IDs stay distinct.                                              |
| PURL package | Versioned canonical PURL, including ecosystem and release. Same package name across npm and RubyGems stays distinct.                                                      |
| Image        | Exact SHA-256 only. Different digests stay distinct. Tag and platform attribution follow Phase 1's existing approved capture path.                                        |
| IaC          | Project source, relative file and stable resource address. Same path/address across projects stays distinct.                                                              |
| Endpoint     | Service, uppercase method and normalized path template. Parameter names do not create duplicate logical route templates. Different service/method values remain distinct. |
| Tenant scope | Different users hash separately. Organization-level interpretation remains unavailable pending the authoritative P4 relation.                                             |

Existing finding IDs and fingerprint implementation are byte-identical. [Test outcomes](PHASE_2_EVIDENCE/reconciliation.json)
