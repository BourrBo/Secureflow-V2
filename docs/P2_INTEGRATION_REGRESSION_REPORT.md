# V2 baseline and reconciliation regression report

> Historical integration record. For the December 4 remediation and its current verification, see [the v2 handoff](P2_SECOND_AUDIT_TEST_EVIDENCE.md).

The baseline and reconciled suites each reproduced these same three failures and two skips. Their pytest identities and result classes were compared using JUnit. The affected V2 test and production files are untouched.

| Test | Result in both runs | Exact observed reason |
| --- | --- | --- |
| test_binary_limits.py::TestIsolationLimits::test_child_gets_the_scaled_cap | Failed | The process stub expects POSIX preexec_fn. The native Windows branch does not pass it, so the stub raises KeyError before checking the memory cap. |
| test_binary_scanners.py::TestUploadIntake::test_valid_apk_and_exe_saved_with_server_chosen_name | Failed | os.access on Windows returns true for X_OK on the uploaded sample. The assertion assumes a POSIX executable-mode bit. |
| test_code_context.py::test_symlink_escaping_scan_root_is_refused | Failed | Creating the test symlink raised Windows error 1314 for missing privilege before the application assertion. |
| test_binary_limits.py::TestIsolationLimits::test_real_child_is_actually_memory_capped | Skipped | RLIMIT_AS is POSIX-only. |
| test_binary_limits.py::test_large_apk_end_to_end | Skipped | The existing opt-in requires SF_LARGE_TESTS=1 and writes about 1.5 GB. |

The associated XML result identifiers are the audit basis. The source characterization regex was also corrected to use an actual word-boundary assertion. Scanner execution used the local public digest and benign ZIP regression. The mutable-tag manual smoke and active DAST reproducer fall outside the counted test collection.
