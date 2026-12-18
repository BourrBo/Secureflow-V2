# Cumulative regression results

The v5 combined run returned **648 passing tests, three inherited Windows failures and two configured skips**. All 606 original dispositions were preserved. All 424 packaged P2 cases passed, including 47 new remediation regressions. The fifth-audit developer replay passed 21/21 separately.

All 180 original backend IDs, 152 original P2 IDs and 19 mapped checks across the 12 historical security findings retained their passing classifications. The three Windows failures remain in the POSIX `preexec_fn`, executable permission and symlink privilege cases. The two configured skips remain the POSIX-only real cap and opt-in large APK. Exact node IDs appear in the reconciliation.

P2-001 passed all six guarded recovery assertions. Fresh local Auth exercised 15 method/path pairs in 18 scenarios. The full suite includes scanner canaries and supported CycloneDX, OpenVEX and CSAF validation, publication, retention and snapshot approval. Upstream Maven yielded 25,611 comparisons with no discrepancies and 42 boundary checks. The retained 953-pair corpus and fresh four-ecosystem checks passed. All 400 public advisory and 108 synthetic signal evaluations reproduced byte for byte.

Ruff, scoped ESLint/Prettier, TypeScript and both builds passed. The whole frontend retained 156 errors and 28 warnings. Whole backend Ruff retained 43 findings outside the P2 scope. Both authenticated browser modes passed, including enabled graph/table parity and project isolation. The original 5173 and 8000 listeners remained unavailable, while Auth and Studio responded in the existing environment. The original application startup cause is undetermined.

[Regression reconciliation](evidence/regression-reconciliation.json) · [P2-001 replay](evidence/recovery.log) · [Maven results](evidence/maven.log) · [Corpus parity](evidence/frozen-parity.json)

