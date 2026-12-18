# Exact independent fixture replay

The unchanged sixth-audit file contains 58 IDs. Its v5 replay reproduced 53 passes and five failures. The unchanged fifth file contains 21 IDs and passed on v5. v6 replay results and the exact per-case dispositions are in the sealed handoff.

| Sixth case family | v5 observed | Required v6 behavior |
| --- | --- | --- |
| NuGet catalog sibling | One scanned input, zero matches | Service returns the unrelated confirmed match and partial coverage |
| Explicit null evaluator | Authoritative result and evaluated state | No signal, invalid withdrawal and partial state |
| Unusable latest evaluator | Eligible earlier signal omitted | Preserve earlier observation and partial coverage |
| Explicit null through pinned route | Authoritative result | No authoritative signal, sanitized partial state |
| Unusable latest through pinned route | Earlier signal omitted | Earlier signal with retained provenance and partial coverage |

One packaged legacy parameter branch explicitly required null to be active. The missing-field branch is unchanged and the null branch now requires rejection and partial coverage. Its original test IDs were preserved. Both independent files are byte-identical to Sixth Audit evidence.

[58-case source](evidence/test_sixth.py) · [21-case source](evidence/test_independent_metadata.py)
