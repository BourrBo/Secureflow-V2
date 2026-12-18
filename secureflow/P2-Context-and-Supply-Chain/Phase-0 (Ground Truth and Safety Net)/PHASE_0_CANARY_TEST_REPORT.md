# Canary test report

**17 characterization cases passed after the Phase 0 update.** The 10 existing IDs also passed before it. The final test suite uses the same scanner engine versions.

| Canary                          | Evidence checked                                                                                                                                             |
| ------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Scanner pin drift               | Semgrep and Checkov requirements, both Trivy Dockerfile versions, exact release hashes and verification order                                                |
| Trivy SCA                       | Package name, versioned PURL, direct relationship, installed/fixed versions, advisory/CVSS/severity and expected canonical fingerprint                       |
| Trivy image                     | Requested image identity in normalized evidence, ecosystem/advisory fields, installed version and no-fix fallback                                            |
| Checkov                         | Single-framework and array reports normalized to the same expected rule, file and line                                                                       |
| Semgrep                         | Expected rule and start/end context retained                                                                                                                 |
| Inputs with limited information | Bare findings preserve established missing metadata defaults. Missing inventory marks the BOM partial. Malformed JSON fails both scanners' runner contracts. |

The combined suite also reran the executable, digest-pinned public Trivy fixture on the frozen cached data. Checkov and Semgrep normalization used synthetic fixtures. The engine pins and installed package versions were independently checked. [Case reconciliation](PHASE_0_EVIDENCE/phase0-test-reconciliation.json) · [Fresh scanner run](PHASE_0_EVIDENCE/after-combined.log)
