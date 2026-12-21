# scriptwatch: advanced setup

Optional parts, for payment pages, audits and teams that want more. Each one stands alone. The basic setup is in the [README](../README.md).

## Advanced setup

For payment pages, audits, and teams that want more. Each part is optional and stands alone.

- [Hear from real browsers](#hear-from-real-browsers): a free header, a receiver and a weekly check
- [Stricter checks for payment pages](#stricter-checks-for-payment-pages): `--strict`, `--compare-agents`, `--browser`
- [Change record and evidence](#change-record-and-evidence): who accepted what and why, and a report for an auditor
- [The script inventory PCI DSS 6.4.3 asks for](#the-script-inventory-pci-dss-643-asks-for)
- [Pin what never changes](#pin-what-never-changes-sri)
- [Quieter alerts](#quieter-alerts): webhooks, reminders, files that change by design
- [Run it more often, or somewhere else](#run-it-more-often-or-somewhere-else)
- [Check a release before you trust it](#check-a-release-before-you-trust-it)

### Hear from real browsers

A check from outside sees what a clean machine gets. Code that shows scanners a clean copy still has to reach its own website from the visitor's browser, and browsers will report that for free, with nothing added to the page: a **Content-Security-Policy in Report-Only mode** is a response header. Every visitor's browser checks what the page loads and sends against it, blocks nothing, and posts a report for anything outside it. Three parts:

**1. The receiver**, on a small server behind HTTPS (browsers report only to HTTPS):

```bash
SCRIPTWATCH_READ_TOKEN=<a long random string> npx github:harvv-hq/scriptwatch#v0.4.5 reports serve
# Report address to put in the policy: https://<this server>/r/<path secret>
```

It accepts reports only at its secret path, only with a report content type, and only bodies that parse as CSP reports. It keeps the page and the blocked address without query strings, the directive and the time; no IP address, cookie or user agent. `GET /health` shows how full its storage is.

**2. The header**, built from what the lock file recorded, so it allows exactly what your page uses today:

```bash
npx github:harvv-hq/scriptwatch#v0.4.5 csp --report-uri https://<this server>/r/<path secret>
#   Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self' https://cdn.shopify.com ...
#   What this cannot see: a skimmer that sends only to a website the policy already allows. Those are your own site and 13: ...
```

**What this cannot see:** code that sends only to a website the policy already allows (your own site, or a compromised analytics account), and code in the page while the policy allows `'unsafe-inline'` (most stores do; nonces remove that). `csp` prints that list for your pages every time. scriptwatch still reports a changed script on those websites; only code running in the page could see more ([see below](../README.md#what-sees-the-shoppers-browser)).

**3. The weekly check**, in the workflow you already have: in GitHub, Settings > Secrets and variables > Actions, add the variable `SCRIPTWATCH_REPORTS_URL` (`https://<this server>/r/<path secret>/summary`) and the secret `SCRIPTWATCH_READ_TOKEN` (the read token). The workflow already reads both; nothing to edit. Each run then also reads the last 7 days of reports, and two reports naming a website the page never used fail the run. Two reports carry nothing that tells visitors apart, so they may come from one browser: the finding says so, and lists the steps to look into it. A website you have checked is added with `scriptwatch reports allow <host> "<why>"`, kept in the lock file. Without GitHub: `scriptwatch reports check` on the receiver's own machine.

**Storage**, with defaults that need no attention: one file a day in `scriptwatch-reports/`, a new file past 50 MB, days older than 30 deleted, and at most 500 MB in all (the oldest days go first; when today alone fills it, new reports are counted and dropped, and the check says so). Reports are read one line at a time, so a large folder never has to fit in memory.

| Option (`reports serve`) | Default | What it does |
|---|---|---|
| `--in <folder>` | `scriptwatch-reports` | where reports are kept |
| `--retention-days <n>` | 30 | days kept |
| `--rotate-mb <n>` | 50 | size at which a day starts a new file |
| `--max-mb <n>` | 500 | the most the folder may hold |
| `--port`, `--host` | 8787, all | where it listens |
| `--secret <s>` or `SCRIPTWATCH_PATH_SECRET` | made once, kept in `<folder>/.path-secret` | the path reports must be sent to |
| `SCRIPTWATCH_READ_TOKEN` | off | lets a scheduled check read `/r/<secret>/summary` |

`scriptwatch reports status` prints how full the folder is (exit 1 when full); a check warns at 80%. A flood over 600 reports a minute is dropped, and a report over 64 KB is refused.

### Stricter checks for payment pages

```bash
npx github:harvv-hq/scriptwatch#v0.4.5 setup <pages> --browser --strict --compare-agents
```

(In the workflow: `strict: true`, `compare-agents: true`, `browser: true`.)

- **`--browser`** loads each page in Chrome and also records every script added while the page runs, for example by a tag manager. Those come and go with random names on every visit, so they are judged by **host**: a script from a host the page never used is CRITICAL; new files from hosts it already uses are notes, or HIGH with `--strict`. The Action installs a pinned Puppeteer and Chrome for you; on your own machine run `npm ci --ignore-scripts --prefix browser` in this repository, or install Puppeteer yourself. Plain mode (the default) reads the HTML and downloads every script it names, and cannot see scripts added while the page runs.
- **`--strict`** makes any script change no rule explains HIGH instead of a note. Expect an occasional HIGH you will accept (see the benchmark).
- **`--compare-agents`** also reads every page and script as an iPhone. Skimmers often target phones and serve desktops a clean copy. A script served differently to a phone, and the same to two desktop downloads, is HIGH (CRITICAL when the phone's copy names a new website).

**Browser mode on a self-hosted runner.** Chrome's sandbox keeps a hostile page from reaching the machine, so scriptwatch never turns it off. Ubuntu 24 and later block what the sandbox needs (`kernel.apparmor_restrict_unprivileged_userns=1`). On GitHub's own runners, which are thrown away after each job, the Action allows it for that job. On a self-hosted runner the setting would outlive the job, so the Action leaves it and warns; allow it yourself with an AppArmor profile for Chrome, or run browser mode on GitHub's runners.

### Change record and evidence

`init`, `accept`, `note` and `reports allow` each add an entry to the lock file's change record: when, who (`GITHUB_ACTOR`, or your login), what changed, and the reason you give with `--reason`. A lock written by 0.4.3 or later refuses an accept with no reason (in the workflow, the reason box), so no entry says "(none given)"; `init --no-require-reason` turns that off. The lock file's git history keeps every version.

```bash
npx github:harvv-hq/scriptwatch#v0.4.5 accept --reason "Reviews app update, approved by Sam"
npx github:harvv-hq/scriptwatch#v0.4.5 evidence --out scriptwatch-evidence.md   # or --json
```

`evidence` writes one dated report: the pages and how they are checked, every script with its reason and fingerprint, the websites browser reports may name and why, the change record, what is open, and which controls it supports evidence for (PCI DSS 4.0 6.4.3 and 11.6.1, SOC 2 CC7.1, CC7.2 and CC8.1). It supports evidence; it does not make anyone compliant, and your assessor decides what counts.

### The script inventory PCI DSS 6.4.3 asks for

6.4.3 wants a written reason for every script on a payment page. Write one per script, or per vendor by URL prefix; it is kept in the lock file:

```bash
npx github:harvv-hq/scriptwatch#v0.4.5 note https://www.googletagmanager.com "Tag Manager: marketing tags. Owner: Sam"
npx github:harvv-hq/scriptwatch#v0.4.5 note "https://your-site.example/checkout#inline" "Theme code: cart totals, consent banner"
npx github:harvv-hq/scriptwatch#v0.4.5 inventory                     # a Markdown table: page, script, SRI, SHA-256, reason
npx github:harvv-hq/scriptwatch#v0.4.5 inventory --require-reasons   # exit 1 while any script has no reason (put it in CI)
```

### Pin what never changes (`sri`)

```bash
npx github:harvv-hq/scriptwatch#v0.4.5 sri
# <script src="https://cdn.example/lib@1.2.3/lib.min.js" integrity="sha384-..." crossorigin="anonymous"></script>
```

Prints an `integrity` attribute for each outside script whose address names a version, checked against the bytes the lock recorded. A browser then refuses to run that file if it changes. Tag managers and "latest" addresses change on purpose and are left out.

### Quieter alerts

- **Webhooks.** Add the secret `SCRIPTWATCH_WEBHOOK` (the workflow reads it), or `--webhook` in a terminal: Slack, Discord or Teams hears about a problem **once** when it is new, a **reminder** every 24 hours while it stays open (`remind-hours`), and **all clear** once when it is gone. Browser reports work the same way, with their own history. The history is kept in GitHub's cache (`state: cache`, the default; if GitHub clears it, an open problem is announced once more), or committed next to the lock file (`state: commit`, which needs `contents: write` on the check job), or not at all (`state: none`).
- **Files that change by design.** A vendor file that changes by region or day: `volatile:` with its URL prefix (in a terminal, `--volatile <prefix>`). It stays an alarm if it starts naming a new website, or starts building an address from pieces. Never mark a payment provider's script volatile.
- **Sites that limit downloads (429).** `--concurrency 2`; it is saved in the lock file.

### Run it more often, or somewhere else

GitHub does not keep a short schedule: [scheduled runs can start late or be dropped when Actions is busy](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule), and a 15-minute schedule often runs hours apart. It turns scheduled workflows off in a public repository with no activity for 60 days, and in a private repository each run costs minutes. For every 15 minutes, use cron on a server you control:

```bash
*/15 * * * * cd /srv/scriptwatch && npx github:harvv-hq/scriptwatch#v0.4.5 check --webhook "$SLACK_WEBHOOK"
```

In Node (`npm install github:harvv-hq/scriptwatch`):

```js
const { snapshot, compare, exitCodeFor } = require('scriptwatch');
const lock = await snapshot(['https://your-site.example/checkout']);
const findings = compare(lock, await snapshot(Object.keys(lock.pages)));
```

### Check a release before you trust it

Each release is built by the `release` workflow in this repository, from its tag, with a signed build-provenance attestation. To check a download came from this repository at that commit:

```bash
gh attestation verify scriptwatch-0.4.5.tgz --repo harvv-hq/scriptwatch
```

Release tags from 0.4.2 on are signed. GitHub shows them as **Verified**. To check one yourself:

```bash
git clone https://github.com/harvv-hq/scriptwatch && cd scriptwatch
git -c gpg.ssh.allowedSignersFile=.github/release-signers verify-tag v0.4.5
```

It prints `Good "git" signature` for the key in [.github/release-signers](../.github/release-signers). A new release key is a change to that file, and it needs a code owner's approval like any other.

Releases are immutable once published, and a ruleset stops anyone moving or deleting a `v*.*.*` tag (`gh api repos/harvv-hq/scriptwatch/rules/branches/main` and the repository's rulesets are public). So `@v0.4.5` above always means the same code. `setup` goes one step further and writes the release's commit SHA, which is the safest pin; `git rev-list -n 1 v0.4.5` prints it. Every command in this README names `#v0.4.5`, so it runs that release; `npx github:harvv-hq/scriptwatch` with no `#v...` runs the newest code on main, which is not a release. A test fails the build if any command here names another version.
