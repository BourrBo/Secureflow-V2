# A5-03 · Reviewed alternate paths

**Requirement N2.3.** In `backend/p2/phase03/paths.py`, breadth-first traversal records an asset once per evidence tier. The fifth-audit synthetic diamond showed that a valid review for the second equal-tier path was lost when the first path claimed the state.

Keep bounded traversal and replay only the exact edge sequences supplied by the existing authorized review feed. Check root, adjacency, depth, cycle, graph membership, digest and parsed evidence before applying the current scope, freshness and outcome checks. A current contradiction still blocks promotion on that edge sequence. Choose the shortest verified candidate, then use ordered edge IDs for stable ties. The existing risk ordering, output cap and path evidence remain in force.

The original diamond now selects its reviewed branch. Tests exercise missing/deleted or wrong-digest evidence, declared shortcuts, stale and unauthorized reviews, cross-scan/project/owner records, contradiction, cycle, duplicate edges, maximum depth and output bounds. No new traversal frontier or graph service was introduced.

[Phase 3 verification](evidence/stage-a.log) · [Performance comparison](P2_PERFORMANCE_REGRESSION_REPORT.md)
