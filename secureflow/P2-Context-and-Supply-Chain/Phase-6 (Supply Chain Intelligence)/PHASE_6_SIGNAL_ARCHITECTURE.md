# Signal architecture

1. An operator validates immutable local evidence envelopes and approves their exact SHA-256 digests. The source policy envelope names allowed publishers, roles, HTTPS origins, paths and maximum evidence age.
2. The existing GET checks the signals feature flag and resolves the authenticated owner's exact project, scan and SBOM digest using Phase 1 authorization. The SBOM supplies versioned canonical package identities.
3. The existing pinned-envelope reader applies size, digest, schema, purpose and time checks. The producer accepts bounded, structured observations and evaluates only eligible package releases. The legacy route also evaluates reviewed assertions, OSV MAL and approved SPDX policy.
4. The route deduplicates by canonical product, category and source URL and orders by that same tuple. The response carries source and observation times, policy and snapshot digests where applicable, rule version, limitations and coverage. A derived entry wins an identical legacy key. An unavailable input channel is explicit.
5. The existing graph's provenance section retrieves the same data in graph and table views on demand. No finding, graph edge or risk-score write exists in this flow.

Approved envelope bytes are the persisted evidence. The route computes a current projection each time. Keep approved historical revisions by immutable hash in operator-controlled storage and preserve the exact SBOM scope under the existing retention and publishing controls. The row references use the approved envelope SHA followed by the SHA of the normalized observation. Legacy row selectors instead identify the rendered normalized signal. This is local evidence traceability. A central operational history and rotation service needs a release owner.

[Source approval](PHASE_6_SOURCE_APPROVAL_GUIDE.md) · [Lifecycle](PHASE_6_SIGNAL_LIFECYCLE_AND_FRESHNESS.md)
