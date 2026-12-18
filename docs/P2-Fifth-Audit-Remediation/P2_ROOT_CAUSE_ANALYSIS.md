# Root causes and scope

| Finding | Exact failure point | Verified before result | Correction |
| --- | --- | --- | --- |
| A5-01 | `phase05/routes.py::compare` | Schema-valid metadata-root-only BOM returned 0 scanned and incomplete | Shared component traversal includes declared root and descendants |
| A5-02 | `phase05/depsentry.py::_write_index` and `compare_snapshot` | Unsupported NuGet version also appeared in affected matches | Native validation controls both indexing and query matching; exact and range scope separated |
| A5-03 | `phase03/paths.py::dependency_paths` | Reviewed alternate was pruned by an already-visited asset at the same tier | Verify exact supplied reviewed edge lists against the bounded graph |
| A5-04 | `phase06/sources.py::malicious_signals` | Malformed newer withdrawal suppressed an eligible active advisory | Validate at revision eligibility, then show sanitized conformance counts |

Scope uses the original roadmap definitions of done and preserves the fifth-audit disposition as historical. There are no new database migrations, scanner pipelines or authorization contracts.

[Resolution register](P2_FINDINGS_RESOLUTION_MATRIX.csv)
