# scriptwatch public benchmark

Written by `bench/report.js` from the daily runs on the `bench-data` branch. 1 day(s), 2026-12-21 to 2026-12-21. Stores: [bench/stores.txt](bench/stores.txt); every lock file and day is on the [bench-data branch](https://github.com/harvv-hq/scriptwatch/tree/bench-data).

Each day every store is checked against the day before with `--strict --compare-agents` (the strictest setting), from GitHub's machines, then re-recorded. Nothing is changed on any store, so every alert is a real change on the store or a false alarm. A person labels them in `bench/labels.json`; the false-alarm rate counts only labelled alerts.

## Last 7 days (1 day(s) so far)

| Mode | Store-days checked | Could be read | Quiet | Alerts per store per day | CRITICAL | Labelled alerts | False alarms among labelled | Check time, median | Check time, p95 |
|---|---|---|---|---|---|---|---|---|---|
| Plain | 27 | 27 (100%) | 21 (78%) | 0.26 | 0 | 0 of 7 | n/a | 3 s | 7 s |
| Chrome (`--browser`) | 6 | 6 (100%) | 2 (33%) | 1.33 | 0 | 0 of 8 | n/a | 12 s | 16 s |

## Last 30 days (1 day(s) so far)

| Mode | Store-days checked | Could be read | Quiet | Alerts per store per day | CRITICAL | Labelled alerts | False alarms among labelled | Check time, median | Check time, p95 |
|---|---|---|---|---|---|---|---|---|---|
| Plain | 27 | 27 (100%) | 21 (78%) | 0.26 | 0 | 0 of 7 | n/a | 3 s | 7 s |
| Chrome (`--browser`) | 6 | 6 (100%) | 2 (33%) | 1.33 | 0 | 0 of 8 | n/a | 12 s | 16 s |

**Chrome reliability, last 7 days:** 7 of 9 Chrome loads (recording or checking) finished (78%); the rest were a bot check or a page that did not load, from GitHub's machines.

## By platform, last 7 days (plain)

| Platform | Stores | Store-days read | Quiet |
|---|---|---|---|
| BigCommerce | 1 | 1 of 1 | 1 (100%) |
| Custom | 2 | 2 of 2 | 1 (50%) |
| Magento | 1 | 1 of 1 | 1 (100%) |
| Next.js | 3 | 3 of 3 | 2 (67%) |
| SFCC | 6 | 6 of 6 | 5 (83%) |
| Shopify | 12 | 12 of 12 | 9 (75%) |
| WooCommerce | 1 | 1 of 1 | 1 (100%) |
| WordPress | 1 | 1 of 1 | 1 (100%) |

"Could be read" is lower when a store rate-limits or shows GitHub's machines a bot check; that is reported as exit 3, never as quiet.

