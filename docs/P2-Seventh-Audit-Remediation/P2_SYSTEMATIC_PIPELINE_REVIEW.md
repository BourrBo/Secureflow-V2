# Advisory pipeline review

| Stage | Depsentry | Supply-chain intelligence |
| --- | --- | --- |
| Source admission | Approved read-only SQLite, digest and freshness retained | Independent bounded pinned feeds and observation policy |
| Identity | Validated CycloneDX and agreeing OSV coordinate, original evidence retained | Shared inventory rules and validated MAL candidate identities |
| Revision | Eligible records and typed selector sets, atomic build | Eligible revisions and per-package unions before selection |
| Applicability | Native exact and ranges subject to existing caps | Exact and independently assessed ranges, visible unknowns |
| Results | Scoped comparison and separate partial coverage | Scoped evidence, per-feed availability, original provenance |
| Persistence | Approved snapshot and evidence storage, no derived finding writes | Persisted SBOM and supplied evidence feed, read-only computed signals |

The review also identified gaps around unknown observation categories, empty MAL snapshots and failed all-source versus one-source reporting. They now have explicit coverage. No authorization route, migration or scanner default needed modification.
