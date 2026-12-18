# Historical failures and skips

| Test ID                                                                                                 | Outcome and reason                                                   |
| ------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `tests/test_binary_limits.py::TestIsolationLimits::test_child_gets_the_scaled_cap`                      | Failed. POSIX preexec_fn assertion on Windows.                       |
| `tests/test_binary_scanners.py::TestUploadIntake::test_valid_apk_and_exe_saved_with_server_chosen_name` | Failed. Windows executable permission assertion.                     |
| `tests/test_code_context.py::test_symlink_escaping_scan_root_is_refused`                                | Failed. WinError 1314 on symlink creation.                           |
| `tests/test_binary_limits.py::TestIsolationLimits::test_real_child_is_actually_memory_capped`           | Skipped. RLIMIT_AS is POSIX only.                                    |
| `tests/test_binary_limits.py::test_large_apk_end_to_end`                                                | Skipped. Existing SF_LARGE_TESTS opt-in writes approximately 1.5 GB. |

Observed dispositions match Phase 6. Shared outcomes remain with the host integration owners and do not count as passes.

[Combined run](PHASE_7_EVIDENCE/combined.log)
