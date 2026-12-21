# scriptwatch public benchmark

Written by `bench/report.js` from the daily runs on the `bench-data` branch. 1 day(s), 2026-12-21 to 2026-12-21. Stores: [bench/stores.txt](bench/stores.txt); every lock file and day is on the [bench-data branch](https://github.com/harvv-hq/scriptwatch/tree/bench-data).

Each day every store is checked against the day before with `--strict --compare-agents` (the strictest setting), from GitHub's machines, then re-recorded. Nothing is changed on any store, so every alert is a real change on the store or a false alarm. A person labels them in `bench/labels.json`; the false-alarm rate counts only labelled alerts.

## Last 7 days (1 day(s) so far)

| Mode | Store-days checked | Could be read | Quiet | Alerts per store per day | CRITICAL | Labelled alerts | False alarms among labelled | Check time, median | Check time, p95 |
|---|---|---|---|---|---|---|---|---|---|
| Plain | 0 | 0 (n/a) | 0 (n/a) | n/a | 0 | 0 of 0 | n/a | n/a | n/a |
| Chrome (`--browser`) | 0 | 0 (n/a) | 0 (n/a) | n/a | 0 | 0 of 0 | n/a | n/a | n/a |

## Last 30 days (1 day(s) so far)

| Mode | Store-days checked | Could be read | Quiet | Alerts per store per day | CRITICAL | Labelled alerts | False alarms among labelled | Check time, median | Check time, p95 |
|---|---|---|---|---|---|---|---|---|---|
| Plain | 0 | 0 (n/a) | 0 (n/a) | n/a | 0 | 0 of 0 | n/a | n/a | n/a |
| Chrome (`--browser`) | 0 | 0 (n/a) | 0 (n/a) | n/a | 0 | 0 of 0 | n/a | n/a | n/a |

## By platform, last 7 days (plain)

| Platform | Stores | Store-days read | Quiet |
|---|---|---|---|

"Could be read" is lower when a store rate-limits or shows GitHub's machines a bot check; that is reported as exit 3, never as quiet.

