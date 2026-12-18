# Signal lifecycle and freshness

1. Retain the approved source envelope, control policy, exact digest, approval receipt and constrained SBOM scope in the existing evidence workflow or restricted local source archive.
2. Evaluate current eligible observations at read time. The snapshot expiry and each source policy's maximum age limit eligibility. Keep current material and historical decisions distinct.
3. To refresh, validate the superseding envelope and its licensing, scope, time and content before approval. Deploy its new exact digest and keep the older allowed revision for audit replay.
4. Withdrawn MAL advisories, reviewer withdrawals, resumed maintenance and unarchival remove applicable current claims. Conflicting eligible claims suppress the affected evaluation. Deleted or inaccessible SBOMs cannot be retrieved through the signal route. Existing evidence holds and deletion authority remain with the Phase 1 lifecycle.
5. The graph displays source and observation times, expiry and rule version. The panel refreshes on a 30-second interval while open, suppresses expired displayed rows on render and reports unavailable evidence on refresh failure.

A current receipt can refer to older active upstream advisory metadata. The observation producer uses per-role age; the legacy MAL channel uses a current pinned revision with past metadata. Operational historical storage, publisher rotation, legal retention and post-revocation service guarantees remain release gates.
