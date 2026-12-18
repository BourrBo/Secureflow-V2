# Maven T01 verification

The exact independent fixture indexes Maven release `1.beta2` inside `[1-alpha1, 1.0)`. v3 missed it while claiming full supported coverage. The current comparator returned the expected advisory `AUDIT-MAVEN-ORDER` with supported coverage.

Apache Maven 3.9.11 compared 25,611 independently selected version pairs with zero disagreements. The retained seed is 819407. All 42 independent SQLite boundary queries passed. They cover the introduced, fixed, last-affected and limit semantics, disjoint and open intervals, separator grouping, qualifier aliases and equivalent forms. The comparator implementation was preserved. [Exact T01 case](PHASE_5_EVIDENCE/t01-current.log) · [Expanded Maven differential](PHASE_5_EVIDENCE/maven-original-differential.log)
