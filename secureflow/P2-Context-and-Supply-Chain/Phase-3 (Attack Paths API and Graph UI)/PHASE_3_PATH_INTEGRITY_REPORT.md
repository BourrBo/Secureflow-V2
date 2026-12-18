# Dependency path integrity

The existing bounded two-strength breadth-first traversal follows only in-snapshot dependency edges with eligible reference locators. It deduplicates edge IDs, avoids revisiting cycle state and retains the stronger parsed chain when a declared shortcut reaches the same asset. Ordering is deterministic on unchanged inputs. There is no name-based joining or addition of new cloud, identity or runtime relationships.

The focused tests cover disconnected components, missing intermediate edges, invalid endpoints, duplicate edges, cycles, unsupported types, the wrong SBOM digest and the stronger alternate. Exact review scopes and bounded walking use existing project, scan and canonical asset IDs. Path evidence carries opaque references. Graph evidence supplies extractor, observation and origin. Stored graph identities and finding fingerprints remain unchanged. [Path tests](test_phase3_graph_contract.py)
