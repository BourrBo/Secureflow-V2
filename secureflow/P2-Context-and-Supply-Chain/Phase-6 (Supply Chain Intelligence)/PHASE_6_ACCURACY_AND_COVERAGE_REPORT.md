# Accuracy and coverage report

| Category            | Cases | Candidate | Authoritative | Declared | Policy match | Withheld |
| ------------------- | ----: | --------: | ------------: | -------: | -----------: | -------: |
| Malicious package   |    22 |         0 |            12 |        0 |            0 |       10 |
| Typosquat           |    22 |        11 |             1 |        0 |            0 |       10 |
| Slopsquat           |    22 |         4 |             1 |        0 |            0 |       17 |
| Package maintenance |    22 |         0 |             2 |        3 |            0 |       17 |
| Licence policy      |    20 |         0 |             0 |        0 |            7 |       13 |
| Total               |   108 |        15 |            16 |        3 |            7 |       67 |

All 108 fixture labels matched in both input orders. Labels were authored from the specified policy with synthetic metadata. This measures rule conformance on limited cases. There is no Phase 6 externally adjudicated package sample to estimate operational precision, recall, registry coverage or false-positive rates. The Phase 5 public benchmark replay reproduced 400 labelled outcomes and its four stored output hashes. Its metrics remain specific to Depsentry versus Trivy.

[Per-case outcomes](PHASE_6_VERIFICATION_CORPUS.csv) · [Frozen summary](PHASE_6_EVIDENCE/corpus-summary.json) · [Phase 5 digest parity](PHASE_6_EVIDENCE/phase5-corpus-hashes.log)
