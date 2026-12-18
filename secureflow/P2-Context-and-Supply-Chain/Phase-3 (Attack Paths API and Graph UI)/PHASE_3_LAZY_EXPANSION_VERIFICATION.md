# Lazy expansion

The first request loads a 24-asset candidate page and bounded adjacent context. Focus issues a separate scoped graph query and leaves the full graph on the server. The path query is issued only for an asset with a current graph response and includes the observed scan and SBOM digest. A changed snapshot yields a sanitized reload response. Repeating the same focus does not append duplicate nodes or edges.

The UI scopes request keys to project, scanner, filters and selection, and passes cancellation to fetch. A newer project remains selected when an old graph request is delayed. Navigation clears selection and resets pagination. Evidence panels look up their identifiers in the current page and lose stale details. Browser check coverage and actual pagination and expansion measurements are included. [Browser evidence](PHASE_3_EVIDENCE/after-browser-enabled.log)
