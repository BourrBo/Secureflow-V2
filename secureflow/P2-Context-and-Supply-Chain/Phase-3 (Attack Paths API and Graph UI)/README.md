# Phase 3 (Attack Paths API and Graph UI)

**U2.1, N2.3 and N2.5**

The ZIP contained no attack-path view. The P2 workspace adds a dependency graph as a feature-flagged dashboard route. It supports SBOM import and rebuild, project, asset and evidence filters, node and edge details, lazy asset expansion and a relationship table.

The scoped API returns bounded dependency paths derived from stored edges. Explicit scanner-backed relationships support the “Evidence-backed Path” label. Declared or inferred relationships can yield “Potential Lead.” Higher validation requires current authorized evidence with exact ordered edge IDs and no contradictory review. P1 risk and KEV enrichment, P3 endpoint inventory, and filters that depend on those records remain pending.

Enable both P2 feature switches with the [local runner](<../Phase-0 (Ground Truth and Safety Net)/local/README.md>) and open the Dependency graph page.

The view filters scanner-linked findings by scanner, severity, reachability status and assessment mode. It shows scoped SBOM provenance, matching finding IDs and the current VEX review for a selected package. Environment and KEV depend on upstream records. The API can consume an operator-pinned review feed once an authorized producer supplies evidence. [Path review configuration](<../Phase-7 (Hardening and Handoff)/REMEDIATION_CONFIGURATION.md>)

The graph accepts scoped provider records for P1 finding risk, KEV and recorded deployment environment. The API verifies the exact owner, project, scan and SBOM before using these records. Finding risk is linked again against current stored scan findings. The path builder sorts bounded candidates by the supplied score, then KEV on ties. A declared shortcut cannot hide a parsed dependency path. The default provider is empty. Integration tests supply an isolated provider fixture.
