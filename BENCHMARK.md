# scriptwatch public benchmark

Written by `bench/report.js` from the daily runs on the `bench-data` branch. 12 day(s), 2026-12-21 to 2027-01-01. Stores: [bench/stores.txt](bench/stores.txt); every lock file and day is on the [bench-data branch](https://github.com/harvv-hq/scriptwatch/tree/bench-data).

Each day every store is checked against the day before with `--strict --compare-agents` (the strictest setting), from GitHub's machines, then re-recorded. Nothing is changed on any store, so every alert is a real change on the store or a false alarm. Each alert is labelled in `bench/labels.json` with who labelled it and why. Labels a person checked and labels an AI wrote from the evidence are counted in separate columns; an AI label is never counted as checked by a person. The first day after recording is a baseline only, so its row is empty.

An alert means a script on that store changed. It is not a sign the store was compromised. The stores are public sites chosen as a sample; they are not affiliated with this project and do not endorse it.

## Last 7 days

| Mode | Store-days checked | Could be read | Quiet | Alerts per store per day | CRITICAL | Alerts | Labelled by a person (false alarms) | Labelled by AI, not checked by a person (false alarms) | Check time, median | Check time, p95 |
|---|---|---|---|---|---|---|---|---|---|---|
| Plain | 189 | 181 (96%) | 85 (47%) | 2.18 | 4 | 395 | 0 | 0 | 2 s | 6 s |
| Chrome (`--browser`) | 55 | 55 (100%) | 6 (11%) | 4.18 | 1 | 230 | 0 | 0 | 12 s | 17 s |

## Last 30 days (12 day(s) so far)

| Mode | Store-days checked | Could be read | Quiet | Alerts per store per day | CRITICAL | Alerts | Labelled by a person (false alarms) | Labelled by AI, not checked by a person (false alarms) | Check time, median | Check time, p95 |
|---|---|---|---|---|---|---|---|---|---|---|
| Plain | 324 | 309 (95%) | 131 (42%) | 2.74 | 17 | 846 | 0 | 0 | 2 s | 7 s |
| Chrome (`--browser`) | 90 | 90 (100%) | 13 (14%) | 4.47 | 15 | 402 | 0 | 0 | 12 s | 18 s |

**Chrome reliability, last 7 days:** 57 of 63 Chrome loads (recording or checking) finished (90%); the rest were a bot check or a page that did not load, from GitHub's machines.

## By platform, last 7 days (plain)

| Platform | Stores | Store-days read | Quiet |
|---|---|---|---|
| BigCommerce | 1 | 7 of 7 | 3 (43%) |
| Custom | 2 | 7 of 14 | 4 (57%) |
| Magento | 1 | 7 of 7 | 0 (0%) |
| Next.js | 3 | 21 of 21 | 20 (95%) |
| SFCC | 6 | 42 of 42 | 25 (60%) |
| Shopify | 12 | 84 of 84 | 32 (38%) |
| WooCommerce | 1 | 7 of 7 | 0 (0%) |
| WordPress | 1 | 6 of 7 | 1 (17%) |

"Could be read" is lower when a store rate-limits or shows GitHub's machines a bot check; that is reported as exit 3, never as quiet.

