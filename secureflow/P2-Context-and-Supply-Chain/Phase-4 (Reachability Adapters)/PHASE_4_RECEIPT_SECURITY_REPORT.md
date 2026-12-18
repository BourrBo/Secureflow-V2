# Receipt security

The operator-pinned feed is local, size-bounded, SHA-256 verified and expiry checked. Exact subject and live authorization checks cover tenant, project, scan, finding, fingerprint, applicable endpoint or image and engine. Duplicate scope records are withheld, stale observations remain unavailable, malformed inputs cannot promote findings, and public POST submission is rejected.

Output carries a digest and opaque selector. Authorization references, raw traces and provider record bodies remain inside intake. The one-day configured envelope is not an issuer-revocation protocol. Platform issuer identity, attestation chain, deployed trust roots, authorization and revocation remain with P4. [Auth and receipt tests](test_phase4_receipt_integrity.py)
