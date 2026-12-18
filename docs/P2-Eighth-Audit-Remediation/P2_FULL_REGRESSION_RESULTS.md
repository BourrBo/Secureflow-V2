# Full regression results

The combined roster reconciles all earlier assertions against v8 and records separate audit replays. Packaged P2, original historical test IDs and the named security regressions overlap the cumulative suite. Counts and actual outcomes are in the packaged metrics and detached final fresh-extraction receipt. Inherited Windows failures and configured skips remain visible.

[Combined roster](evidence/combined-roster.csv) · [Runtime verification metrics](evidence/test-results.json)

The initial working-project run recorded 766 passes, four failures and two skips. The extra shared licence fixture failure reproduced on unchanged v7 between local and UTC midnight. It passes with process-local TZ set to UTC. The final UTC working-project rerun includes four added verified-cutoff regressions and recorded 771 combined passes, three inherited failures and two configured skips. All 547 P2 cases passed, including all 48 new cases, and all 332 historical IDs and 19 security regression checks passed. [Final working-project run](evidence/cutoff-working.log) · [v7 clock reproduction](evidence/clock-baseline.log) · [UTC test](evidence/clock-utc.log)
