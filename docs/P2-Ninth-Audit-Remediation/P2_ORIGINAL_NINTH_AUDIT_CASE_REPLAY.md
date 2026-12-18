# Original ninth-audit case replay

The two independent test scripts came directly from the checksum-verified ninth audit. No test inputs or expectations were modified. The 20 callable cases and three mounted cases are distinct. Repeating the callable cases in UTC and UTC+05:30 does not increase the unique case total.

| Group | Sealed v8 | v9 working replay |
| --- | --- | --- |
| Callable, run in both timezone settings | 18 passed, two failed in each | 20/20 in each |
| Authenticated on disposable PostgreSQL and Supabase | One passed, two failed | 3/3 |
| Unique cases | 19/23 | 23/23 |

All four independent failures passed. The current exact envelope returned evaluated owned MAL evidence. The verified future envelope returned unavailable coverage and zero signals. The unrelated owner remained denied. The final archive replay is recorded in the detached receipt and in the handoff's fresh extraction evidence.

[Callable result](evidence/fixed-pure-utc.log) · [Non-UTC result](evidence/fixed-pure-ist.log) · [Real Auth result](evidence/fixed-http.log)
