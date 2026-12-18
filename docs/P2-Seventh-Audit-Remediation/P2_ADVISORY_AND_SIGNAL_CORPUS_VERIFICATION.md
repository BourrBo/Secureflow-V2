# Advisory and signal corpus verification

The public replay re-evaluates all 400 frozen labels. The synthetic replay re-evaluates all 108 signal cases in forward and reversed order. The historical expectations and their files remain intact. The digest comparison and field-level delta evidence identify differences introduced by deterministic SQLite row ordering. Scanner agreement, historical labels and synthetic conformance have separate meanings.

[Digest parity and exact differences](evidence/corpus-verification.json) · [Apache Maven 25,611 pairs and 42 boundaries](evidence/maven.log) · [T01](evidence/t01.log)
