# scriptwatch public benchmark

Written by `bench/report.js` from the daily runs on the `bench-data` branch. 3 day(s), 2026-12-21 to 2026-12-23. Stores: [bench/stores.txt](bench/stores.txt); every lock file and day is on the [bench-data branch](https://github.com/harvv-hq/scriptwatch/tree/bench-data).

Each day every store is checked against the day before with `--strict --compare-agents` (the strictest setting), from GitHub's machines, then re-recorded. Nothing is changed on any store, so every alert is a real change on the store or a false alarm. Each alert is labelled in `bench/labels.json` with who labelled it and why. Labels a person checked and labels an AI wrote from the evidence are counted in separate columns; an AI label is never counted as checked by a person. The first day after recording is a baseline only, so its row is empty.

An alert means a script on that store changed. It is not a sign the store was compromised. The stores are public sites chosen as a sample; they are not affiliated with this project and do not endorse it.

## Last 7 days (3 day(s) so far)

| Mode | Store-days checked | Could be read | Quiet | Alerts per store per day | CRITICAL | Alerts | Labelled by a person (false alarms) | Labelled by AI, not checked by a person (false alarms) | Check time, median | Check time, p95 |
|---|---|---|---|---|---|---|---|---|---|---|
| Plain | 81 | 78 (96%) | 27 (35%) | 4.97 | 13 | 388 | 0 | 0 | 3 s | 8 s |
| Chrome (`--browser`) | 21 | 21 (100%) | 5 (24%) | 5.62 | 12 | 118 | 0 | 0 | 11 s | 18 s |

## Last 30 days (3 day(s) so far)

| Mode | Store-days checked | Could be read | Quiet | Alerts per store per day | CRITICAL | Alerts | Labelled by a person (false alarms) | Labelled by AI, not checked by a person (false alarms) | Check time, median | Check time, p95 |
|---|---|---|---|---|---|---|---|---|---|---|
| Plain | 81 | 78 (96%) | 27 (35%) | 4.97 | 13 | 388 | 0 | 0 | 3 s | 8 s |
| Chrome (`--browser`) | 21 | 21 (100%) | 5 (24%) | 5.62 | 12 | 118 | 0 | 0 | 11 s | 18 s |

**Chrome reliability, last 7 days:** 21 of 27 Chrome loads (recording or checking) finished (78%); the rest were a bot check or a page that did not load, from GitHub's machines.

## By platform, last 7 days (plain)

| Platform | Stores | Store-days read | Quiet |
|---|---|---|---|
| BigCommerce | 1 | 3 of 3 | 1 (33%) |
| Custom | 2 | 3 of 6 | 2 (67%) |
| Magento | 1 | 3 of 3 | 0 (0%) |
| Next.js | 3 | 9 of 9 | 8 (89%) |
| SFCC | 6 | 18 of 18 | 9 (50%) |
| Shopify | 12 | 36 of 36 | 4 (11%) |
| WooCommerce | 1 | 3 of 3 | 0 (0%) |
| WordPress | 1 | 3 of 3 | 3 (100%) |

"Could be read" is lower when a store rate-limits or shows GitHub's machines a bot check; that is reported as exit 3, never as quiet.

