# Graph and dependency API

All routes retain their existing authenticated P2 enablement and project owner boundary. Examples show suffixes after `/api/p2/v1/projects/{project_id}/graph`.

| Request                                                             | Behavior                                                                                                                                                       |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET ?limit=24&offset=0`                                            | Bounded page, context node markers, evidence and filter availability.                                                                                          |
| `GET ?asset={asset_id}&scanner=sca`                                 | Bounded focused relationships, authorized finding and VEX references and snapshot identity.                                                                    |
| `GET /paths/{asset_id}?depth=3&scan_id={scan}&sbom_digest={digest}` | Scoped paths based on the current graph. Supplying neither snapshot parameter remains supported. A stale pair returns 409; either parameter alone returns 422. |
| `POST /rebuild/{scan_id}/{digest}`                                  | Existing authorized rebuild and per-project lock; expected conflicts return 409.                                                                               |
| `GET /legacy-context`                                               | Existing native path graph plus exact linked scanner evidence where available.                                                                                 |

Malformed limits, enum values and identifiers return validation errors. Unknown assets, missing graph paths and foreign projects return 404 within their documented scope. Graph absence returns an explicit empty state. Capacity returns 429 and database timeouts return sanitized 503 with retry hints. The fixture verified checks before database work and after physical evidence deletion. [API contract tests](test_phase3_graph_contract.py)
