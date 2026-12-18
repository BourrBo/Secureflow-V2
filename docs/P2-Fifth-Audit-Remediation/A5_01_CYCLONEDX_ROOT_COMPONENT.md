# A5-01 · CycloneDX metadata component

**Requirement N2.6.** In `backend/p2/phase05/routes.py`, the Depsentry route previously walked only the top-level `components` tree. The independent schema-valid 1.6 metadata-root-only fixture with an affected version returned zero scanned and incomplete.

The existing CycloneDX walker now lives with P2 evidence parsing and is shared by the Depsentry, OpenVEX and signals consumers. It walks regular and metadata component trees, including nested children. The route passes only declared package URLs to the existing canonical package and ecosystem checks. Exact duplicate PURLs are reconciled by the existing matcher. Missing identity, missing version, malformed PURLs and unsupported ecosystems cannot become guessed packages.

The exact reproduction now scans one package and returns affected. New test cases exercise CycloneDX 1.5 and 1.6, positive and unaffected roots, duplicates, nested components, distinct identities with shared short names, multiple advisory matches, and unsupported or absent identity. No changes to finding fingerprints, data schemas or scanners were needed.

[Phase 5 regression evidence](evidence/stage-b.log)
