# Original audit fixture replay

The untouched fifth-audit fixture was copied by exact bytes and its SHA-256 recorded. The protected Phase 7 base passed 17 and failed the four findings. After correction the same test IDs and assertions passed 21/21. The final fresh archive again ran the complete untouched fixture, including all four exact reproductions.

- A5-01 now evaluates the metadata root.
- A5-02 retains unsupported status without an affected match for the invalid release.
- A5-03 selects the reviewed eligible alternate.
- A5-04 retains the eligible older advisory and does not confer authority on malformed metadata.

The fixture remains developer-replayed evidence. The independent audit record has not been rewritten.

[Before](evidence/original-before.log) · [After](evidence/exact-after.log) · [Fixture](evidence/test_independent_metadata.py)
