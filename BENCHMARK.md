# scriptwatch public benchmark

Written by `bench/report.js` from the daily runs on the `bench-data` branch. 13 day(s), 2026-12-21 to 2027-01-02. Stores: [bench/stores.txt](bench/stores.txt); every lock file and day is on the [bench-data branch](https://github.com/harvv-hq/scriptwatch/tree/bench-data).

Each day every store is checked against the day before with `--strict --compare-agents` (the strictest setting), from GitHub's machines, then re-recorded. Nothing is changed on any store, so every alert is a real change on the store or a false alarm. Each alert is labelled in `bench/labels.json` with who labelled it and why. Labels a person checked and labels an AI wrote from the evidence are counted in separate columns; an AI label is never counted as checked by a person. The first day after recording is a baseline only, so its row is empty.

An alert means a script on that store changed. It is not a sign the store was compromised. The stores are public sites chosen as a sample; they are not affiliated with this project and do not endorse it.

## Last 7 days

| Mode | Store-days checked | Could be read | Quiet | Alerts per store per day | CRITICAL | Alerts | Labelled by a person (false alarms) | Labelled by AI, not checked by a person (false alarms) | Check time, median | Check time, p95 |
|---|---|---|---|---|---|---|---|---|---|---|
| Plain | 189 | 181 (96%) | 89 (49%) | 1.81 | 5 | 328 | 0 | 0 | 2 s | 6 s |
| Chrome (`--browser`) | 57 | 57 (100%) | 6 (11%) | 4.46 | 3 | 254 | 0 | 0 | 12 s | 17 s |

## Last 30 days (13 day(s) so far)

| Mode | Store-days checked | Could be read | Quiet | Alerts per store per day | CRITICAL | Alerts | Labelled by a person (false alarms) | Labelled by AI, not checked by a person (false alarms) | Check time, median | Check time, p95 |
|---|---|---|---|---|---|---|---|---|---|---|
| Plain | 351 | 335 (95%) | 148 (44%) | 2.56 | 18 | 859 | 0 | 0 | 2 s | 7 s |
| Chrome (`--browser`) | 99 | 99 (100%) | 14 (14%) | 4.54 | 17 | 449 | 0 | 0 | 12 s | 18 s |

**Chrome reliability, last 7 days:** 59 of 63 Chrome loads (recording or checking) finished (94%); the rest were a bot check or a page that did not load, from GitHub's machines.

## By platform, last 7 days (plain)

| Platform | Stores | Store-days read | Quiet |
|---|---|---|---|
| BigCommerce | 1 | 7 of 7 | 3 (43%) |
| Custom | 2 | 7 of 14 | 4 (57%) |
| Magento | 1 | 7 of 7 | 0 (0%) |
| Next.js | 3 | 21 of 21 | 19 (90%) |
| SFCC | 6 | 42 of 42 | 27 (64%) |
| Shopify | 12 | 84 of 84 | 36 (43%) |
| WooCommerce | 1 | 7 of 7 | 0 (0%) |
| WordPress | 1 | 6 of 7 | 0 (0%) |

"Could be read" is lower when a store rate-limits or shows GitHub's machines a bot check; that is reported as exit 3, never as quiet.

