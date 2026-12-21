# scriptwatch

**scriptwatch tells you when a script on your site changes, and it adds nothing to the page.** Every third-party tag you load (a tag manager, chat, reviews, A/B testing, analytics, a payment widget) runs with full access to your page. If one is changed without your say, by the vendor, by someone who took over the vendor's account, or by an attacker, scriptwatch fails a GitHub Actions run and tells you what changed. Free and open source (MIT), from [Harvv](https://harvv.com/?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_top). No account, no API key, nothing sent to us.

**Set it up in two minutes:** [no code](#set-it-up-with-no-code) · [with an AI assistant](#set-it-up-with-an-ai-assistant) · [from a terminal](#set-it-up-from-a-terminal) · [advanced](docs/advanced.md#advanced-setup)

```bash
npx github:harvv-hq/scriptwatch#v0.4.5 init https://your-site.example/checkout https://your-site.example/cart
# https://your-site.example/checkout: 14 script files, 6 scripts in the page
# Wrote scriptwatch.lock.json. Commit it, then run scriptwatch check on a schedule.

npx github:harvv-hq/scriptwatch#v0.4.5 check
# https://your-site.example/checkout
#   CRITICAL https://cdn.reviews.example/widget.js changed and now names collect.evil.example
```

Example output; the hosts are made up. One dependency, [parse5](https://github.com/inikulin/parse5), the HTML parser that follows the standard. Node 20 or newer.

## What people use it for

| Use | Pages to watch | Why |
|---|---|---|
| **Third-party tags on any site** | Home page and your busiest templates | A tag you trust is changed, or starts loading something new. In November 2026 code added to Optimizely-hosted scripts reached 178 organizations' sites this way ([BankInfoSecurity](https://www.bankinfosecurity.com/optimizely-flaw-exposes-178-organizations-to-web-skimmers-a-33422)). |
| **Checkout and payments** | Cart, checkout, payment, order confirmation | Card skimming (Magecart, formjacking): a changed script that sends card details to a new website. Supports evidence for PCI DSS 4.0 6.4.3 and 11.6.1. |
| **Sign-in and account pages** | Login, sign-up, password reset, account | A script that reads what people type into the password or email field. |
| **Lead and contact forms** | Quote, contact, booking, application forms | Names, phone numbers and messages are as easy to copy as card numbers. |
| **Donation, member and patient portals** | Donate, renew, sign-in, forms | The same scripts and the same risk as a checkout, often with fewer people watching them. |
| **Agencies and freelancers** | Each client's key pages, one lock file each | Hear about a changed script before the client does. |
| **Change control for an audit** | Any of the above | Every accepted change is kept with when, who and why, and `scriptwatch evidence` prints the report ([change record](docs/advanced.md#change-record-and-evidence)). |

## Set it up with no code

You need a GitHub account (free). Nothing to install.

1. On GitHub, click **New repository**, name it `site-watch`, choose **Private**, and click **Create**.
2. Click **creating a new file**, and name it `.github/workflows/scriptwatch.yml`.
3. Paste this, put your own pages under `pages:`, and click **Commit changes**:

<!-- Generated from src/workflow.js: node scripts/readme-workflow.js. test/docs-pins.test.js fails if it differs. -->
```yaml
# Written by scriptwatch setup: tells you when a script on these pages changes.
# Docs: https://github.com/harvv-hq/scriptwatch   What a finding means: https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=workflow
# GitHub starts scheduled jobs late (often hours apart); a failed run emails you.
# scriptwatch is pinned to the release tag v0.4.5, which cannot be moved; scriptwatch setup writes its commit SHA instead. Never change one to @v0 or @main,
# and do not give the 'check' job more permissions: it runs on a schedule, with no one watching.
name: scriptwatch
on:
  schedule:
    - cron: '17 */6 * * *'
  workflow_dispatch:
    inputs:
      action:
        description: "check (default), record (first run), or accept (today's scripts are fine)"
        type: choice
        options: [check, record, accept]
        default: check
      reason:
        description: 'For accept (needed): what changed and who approved it'
        default: ''
permissions: {}
jobs:
  record:
    if: github.event_name == 'workflow_dispatch' && inputs.action != 'check'
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: harvv-hq/scriptwatch@v0.4.5
        with:
          mode: ${{ inputs.action }}
          reason: ${{ inputs.reason }}
          pages: |
            https://your-site.example/cart
            https://your-site.example/checkout
          lock: scriptwatch.lock.json
          browser: true
          strict: true
          compare-agents: true
  check:
    needs: record
    if: always() && (needs.record.result == 'success' || needs.record.result == 'skipped')
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ github.ref_name }}
          persist-credentials: false
      - uses: harvv-hq/scriptwatch@v0.4.5
        with:
          lock: scriptwatch.lock.json
          browser: true
          strict: true
          compare-agents: true
          # Each of these is off while it is empty. Set them in Settings > Secrets and variables > Actions.
          webhook: ${{ secrets.SCRIPTWATCH_WEBHOOK }}                # Slack, Discord or Teams
          reports-url: ${{ vars.SCRIPTWATCH_REPORTS_URL }}           # your reports serve receiver's /summary address
          reports-token: ${{ secrets.SCRIPTWATCH_READ_TOKEN }}
```

4. Open the **Actions** tab, pick **scriptwatch**, click **Run workflow**, choose **record**, and run it. That records every script on those pages as `scriptwatch.lock.json`.

From then on GitHub checks about every 6 hours and **emails you when a run fails**: a script or security header changed, or a page could not be checked (the run summary says which, and links to [what each finding means](https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_nocode)).

When a change is one you expected (you added an app, a vendor shipped an update): **Run workflow**, choose **accept**, and write what changed and who approved it. That is kept in the lock file as your change record.

The scheduled job can only read your repository; only the job you start by hand may save the lock file. Every `uses:` line is pinned to one exact version, so nobody can change the code your workflow runs. Leave both as they are.

## Set it up with an AI assistant

Paste this into Claude Code, Codex, Cursor, Copilot or ChatGPT with a terminal:

```text
Set up scriptwatch (https://github.com/harvv-hq/scriptwatch) to tell me when a script on my site changes.
Read its AGENTS.md first and follow it. The pages to watch are:
https://your-site.example/
https://your-site.example/checkout
```

[AGENTS.md](AGENTS.md) gives the assistant the exact steps and the basic setup, and what it must never do: accept a CRITICAL change for you, widen the workflow's permissions, switch a pinned version to a tag, or turn a check off to make a run green.

## Set it up from a terminal

```bash
cd your-site-repo
npx github:harvv-hq/scriptwatch#v0.4.5 setup https://your-site.example/ https://your-site.example/checkout
git add scriptwatch.lock.json .github/workflows/scriptwatch.yml && git commit -m "Watch site scripts" && git push
```

`setup` records the scripts, writes the workflow above with every action pinned to a commit SHA, and prints the optional next steps. It refuses to write a lock file if any page or script could not be read (exit 3), so a broken baseline never becomes your normal.

That is the whole basic setup. Everything below is optional.

## What it tells you

| Level | What happened | What to do |
|---|---|---|
| CRITICAL | A script changed and now names a host it never named (a website named in code; scriptwatch cannot see whether data goes there); an existing Content-Security-Policy now allows a website the page never used (current kits add their host to the policy instead of removing it); a new script from a host the page never used (even one the checker could not download); code in the page names a new host; a form now posts to a new host; the page's `<base href>` changed; a script now redirects to a new host | Look now. This is what a skimmer looks like. |
| HIGH | A script's bytes changed; a new script from a host the page already uses (a second tag manager container counts); a new import map, `data:` script or `srcdoc` frame; a frame, embedded object or meta refresh now points at a new host; a page or script could not be read, or the page answered with a bot check; more scripts than scriptwatch keeps; the CSP header or a CSP `<meta>` tag was loosened, changed or removed, or a policy appeared that allows a website the page never used; another security header was removed or changed; a random-looking id in a script address changed though it stayed put when the page was read twice; a script lost its `integrity` attribute; a linked file that answered 404 now serves code (CRITICAL if it names a new website); a script is served differently to a phone; more code in the page builds an address from pieces; a changed script names only a documentation website (`developer.mozilla.org`); with `--strict` (what `setup` uses): code in the page or a run-time script changed, a known vendor loader's code gained new words, or a changed file was also served in its old version | Look today. Most are an update by the vendor; confirm it. |
| info | A script was removed; a linked file now answers 404; only tokens and numbers in a script changed; a script rebuilt per visitor changed; code written into the page changed but names no new host (tokens, prices, tests); a script you marked `--volatile` changed but names no new host; bot protection or a file rebuilt per visitor changed; without `--strict`, a known vendor loader changed or a file was served in more than one version; an integrity attribute no longer matches | Nothing unless it surprises you. |

A finding stays until you accept the change (Actions > scriptwatch > Run workflow > `accept`, or `scriptwatch accept --reason "..."` in a terminal). A CRITICAL one can only be accepted from a terminal, with `--yes`. The run stays red until then. Findings from browser reports are not cleared by accept: the output says what to do.

**Alerts.** With `--webhook`, Slack, Discord or Teams hears about a problem **once** when it is new, a **reminder** every 24 hours while it stays open (`--remind-hours`), and **all clear** once when everything checks out again. Each problem has an id and the time it was first seen. The history is kept in `*.state.json` next to the lock file, apart from the lock, which changes only when you accept. In the Action, `state: cache` (default) keeps it in GitHub's cache: if GitHub clears that, an open problem is announced once more. `state: commit` commits it next to the lock, only when it changes, so it survives anything. When a check is incomplete the output says so in those words, and that the lock file was not changed.

**How well it watched** is reported apart from what it found: a line under the findings and in each alert says how many pages and scripts were read and under which rules (`health` in `--json`). `scriptwatch status` shows what is watched and what is open without downloading anything, and `scriptwatch doctor` checks that the setup can work.

**Exit codes:** **0** nothing to look at · **1** something HIGH or CRITICAL changed · **2** usage or file error · **3** could not check: a page or script could not be read and nothing else changed (also: `init`, `accept` or `show` did not finish) · **4** the webhook could not be told. A red build always means look; exit 3 says it is the check, not your page, that needs attention.

## What we measured

Real pages load more outside scripts than anyone can watch by hand, and a new one is rare enough to be worth a look. In a sample of 2.3 million page loads on sites Harvv measures (20 November to 19 December 2026, counted by the Harvv pixel in shoppers' browsers):

- The middle site loaded scripts from **15 outside websites** (the middle half: 11 to 22; the most: 52).
- In the last two weeks, **67% of sites** saw at least one script website that had not appeared in the 16 days before. Most were one-offs: 12 of those 27 websites appeared on a single page load, most likely added by one shopper's browser extension or a one-off test.
- Only **11% of sites** gained a new script website that reached at least 0.5% of their page loads.

So a check from a clean machine, which no shopper's extension can touch, is quiet on a normal day. When it speaks, look. The full write-up: [How to check your checkout for a Magecart skimmer](https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_measured).


## Advanced setup

Optional, for payment pages, audits and teams that want more: browser reports, stricter checks, a change record and evidence for an auditor, the PCI DSS 6.4.3 script inventory, SRI pins, quieter alerts, running it more often, and checking a release. All of it is in [docs/advanced.md](docs/advanced.md).

## Reference

What changes on its own and what is still an alarm, what it checks, and every command and option: [docs/reference.md](docs/reference.md). `scriptwatch --help` prints the commands.

## Benchmark

Every day GitHub checks 27 public stores with the strictest settings and publishes the result in [BENCHMARK.md](https://github.com/harvv-hq/scriptwatch/blob/bench-data/BENCHMARK.md). How it is run and what the first run found: [docs/reference.md](docs/reference.md#benchmark-public-stores-checked-every-day).

## What it does not see

Read this before you rely on it.

- **Scripts added while the page runs, in plain mode.** A tag manager or a script can add another script after the page loads, and a module's own `import` lines load more files. Plain mode does not run anything, so it sees those only when the script that adds them changes. Browser mode sees them, by host: new code from a host the page already uses (a republished tag manager container loading from googletagmanager.com) is only a note there, unless you use `--strict`, which makes it HIGH.
- **Files whose code cannot be compared.** Bot protection from the store's own address and files `init` saw change between two downloads are rebuilt every time, so only new websites and decoding are watched in them; each run says how many there are and `scriptwatch status` names them. A file you mark `--volatile` is treated the same way. Known vendor loaders (Google, Meta, Bing, TikTok) are compared by the words their code uses in `--strict`, so a Tag Manager publish that adds code is HIGH, while Google rebuilding the same container is not: that is the point, since a tag manager is how most skimmers reach a checkout. If your team publishes often, accept each one with a reason, or mark the container `--volatile` and accept the gap.
- **A payload hidden in a token.** Changes that touch only generated-looking tokens and numbers are notes, except in a file that also decodes or runs text (`atob`, `eval`, `new Function`), where they stay HIGH. A skimmer that hides in a token-shaped string of a file that does not decode it would be a note; it still has to name a website to send to, which is checked.
- **A skimmer that hides from checks.** Some only load for one country, a logged-in shopper, a real browser, or one visit in ten. `--compare-agents` catches the ones that treat phones differently; GitHub's machines still use published address ranges. **This is the biggest gap for any check from outside.** Browser reports close part of it from real browsers, for free: [Hear from real browsers](docs/advanced.md#hear-from-real-browsers).
- **Hosts built from pieces.** A host written as `"col"+"lect"`, base64 or another encoding is not found as a host. That is why a change of code is the alarm, not a list of spellings: a script file whose code changed is HIGH, and in `--strict` that holds on every path except files rebuilt on every download and files you mark `--volatile`. Code that starts building an address from pieces (`'https://ev'+'il.example'`, `String.fromCharCode`, `fromCodePoint`, `atob`) is HIGH on every path. Addresses written out are read the way the browser reads them: a `user@` part in front, string escapes, backslashes for slashes, full-width dots (`evil。example`), international names, percent-encoded hosts and IPv6 addresses.
- **Cookies and headers outside the list.** It watches CSP (header, Report-Only, `<meta>`) and `Strict-Transport-Security`, `Permissions-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` and the three `Cross-Origin-*` policies. Not cookies or other headers.
- **An account id under a name it does not know, when the page cannot be read twice.** Each page is read twice; a random-looking value that stays the same both times is treated as an id (so `?wid=` swapped for another value is HIGH) and one that differs is a session id. If the second read fails, that check is skipped for the run.
- **Service workers and what code does with a form.** A script that registers a service worker, or reads a card field and sends it with `fetch`, is seen only through the hosts it names and its bytes changing.
- **Your payment provider's own page or iframe.** It checks the pages you list, not pages on someone else's domain.

It is an alarm, not a lock. To stop a changed script from running, use [Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) on scripts that should never change, and a [Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP) that names the hosts your pages may send to.

**About PCI DSS and SOC 2.** PCI DSS 4.0 6.4.3 asks that every script on a payment page is authorized, has a written reason, and is checked for integrity; 11.6.1 asks for a way to detect unauthorized changes to the security headers and script contents of payment pages *as the shopper's browser receives them*. scriptwatch gives you the list with a reason for each (`inventory`), detects changes to scripts and headers in what a clean machine receives, and with browser reports hears from real browsers for what a policy covers. That makes it the control you can run with nothing on the page; it is not the shopper's browser. SOC 2 asks you to detect changes (CC7.1, CC7.2) and to authorize them (CC8.1): the change record and `evidence` show both. None of this by itself makes anyone compliant; ask your assessor what counts.

**The machine that runs it.** A page can name any address. scriptwatch refuses private and local addresses (cloud metadata, localhost, your office network) and a redirect from https to http, unless you pass `--allow-private`. In browser mode every connection Chrome makes, WebSockets and workers included, goes through a proxy scriptwatch runs on the same machine, which resolves the host itself, refuses a private address and connects to the address it checked. Popups are closed and `window.open` does nothing. In plain mode the address is checked in the lookup the connection itself uses, so a host whose DNS answer changes between a check and the request cannot get through either.

## Questions

**How do I know if a third-party script on my site was hacked?** Compare what your pages load today with what they loaded when you knew they were fine. Hacked code has to change a script, add one, or send data somewhere new, so it shows up as a new or changed script, or a script that names a new website. Record on a known-good day, then check on a schedule.

**How do I know if my checkout has a Magecart skimmer?** Compare what your payment pages load today with what they loaded when you knew they were clean. A skimmer has to add code and send the card somewhere, so it shows up as a new or changed script, or a script that names a new website. Run `scriptwatch init` on a known-good day, then `scriptwatch check` on a schedule.

**Is this enough for PCI DSS 11.6.1?** Not by itself. 11.6.1 asks you to detect unauthorized changes to the scripts and security headers of payment pages as the shopper's browser receives them, at least once every seven days (or as often as your risk analysis sets). scriptwatch covers scripts and security headers from a clean machine, and `reports` hears from real shoppers' browsers through CSP reports for what a policy covers. Your assessor decides what counts.

**How is this different from Subresource Integrity (SRI) and Content Security Policy (CSP)?** SRI and CSP block: SRI refuses a script whose bytes changed, CSP refuses hosts you did not list. scriptwatch tells you: it covers the scripts SRI cannot pin (tag managers and vendor widgets that change on purpose) and catches a CSP that was loosened. Use all three.

**Does it add a script to my checkout?** No. It reads your pages from outside, like a visitor. The paid monitors that watch the shopper's browser mostly work by adding their own tag, which then needs its own 6.4.3 authorization; scriptwatch adds nothing.

**Does it work on Shopify?** It works on any page a browser can open, including a Shopify store's home, product and cart pages (see [the benchmark](docs/reference.md#benchmark-public-stores-checked-every-day)). Shopify's own checkout runs on Shopify's servers and limits which scripts can run there, so watch the pages you control.

**Why not watch my own site from my browser?** Your browser's extensions add scripts too. In our sample, 12 of 27 newly seen script websites appeared on a single page load. A check from a clean machine does not see those, so its alarms are about your site.

## What sees the shopper's browser

scriptwatch and browser reports tell you that a script changed or that a browser reached a new website. They do not see what a script did on the page, or code that sends to a website the policy allows. That needs something in the visitor's browser.

[Harvv](https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_browser) is one of those: its pixel counts the script websites each page loads in real visitors' browsers and, the next day, tells the site owner when a new one has started loading, beside the behaviour data it is for. It does not judge whether a script is malicious. Run scriptwatch either way; it costs nothing and needs nothing on the page. [Free site audit](https://harvv.com/audit?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_audit).

## Contributing

Suggested fixes are welcome, and every pull request is read by a person before it can merge. A pull request can hide a script, a dependency, or instructions for an AI assistant, so a check lists every such line for a maintainer, and changes to the Action, workflows, dependencies and AGENTS.md need a code owner. How it works: [CONTRIBUTING.md](CONTRIBUTING.md). Found a way past scriptwatch? See [SECURITY.md](SECURITY.md).

## Tests

```bash
npm test   # a local shop that gets a skimmer added in over 50 ways, every bypass closed so far,
           # what the public-store benchmark found, and the supply-chain rules (browser tests need Puppeteer)
```

CI runs them on Node 20, 22 and 24, and in Chrome, on every push and pull request; the Chrome job fails if the browser tests were skipped.

## Who built it

[Harvv](https://harvv.com/?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_about) runs a script on its customers' pages, checkout included, which makes it the kind of trusted tag attackers ride in on. scriptwatch is the check we wanted for that kind of script, made general so you can point it at every script on your own pages.

## Maintenance

Harvv maintains scriptwatch and uses it on its own pages. Every release is a signed tag that cannot be moved, with its changes in [CHANGELOG.md](CHANGELOG.md); a change that makes something louder or quieter is called out there, and a lock file written by one 0.3 or 0.4 release is read by every other ([going back](docs/reference.md#going-back-to-an-earlier-version)). It is MIT, so every release stays yours to run and fork whatever happens to us. Security reports: [SECURITY.md](SECURITY.md).

**Using it?** [Tell us where and how it has gone](https://github.com/harvv-hq/scriptwatch/issues/new?template=using-it.md), false alarms included. It is the most useful thing you can send us, and it helps the next person decide whether to trust it.

## License

MIT. One file is not ours: `src/public-suffix-list.dat` is the [Public Suffix List](https://publicsuffix.org/), under the Mozilla Public License 2.0, with its notice kept at the top of the file.
