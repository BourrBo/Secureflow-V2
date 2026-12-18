# Reachability API and UI

The existing read-only endpoint is `GET /api/p2/v1/projects/{project_id}/findings/{finding_id}/reachability`. It retains result schema v1.0 and adds evidence source, analysis kind, observation time and analysis state. Unknown, missing, stale, unsupported, conflicting and incomplete states remain explicit. A claimed negative is limited to its completed supported scope.

The opt-in P2 graph can open reachability evidence for an authorized linked finding. Graph and table use the same selection and data. Shared findings dialog integration remains a proposed patch. [Current browser screenshot](PHASE_4_EVIDENCE/browser-enabled-reachability.png) · [Browser results](PHASE_4_EVIDENCE/browser-enabled.log)
