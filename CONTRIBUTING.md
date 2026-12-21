# Contributing

Suggested fixes are welcome: a way past scriptwatch, a false alarm on a real site, a clearer sentence. This
page says how a fix gets in, and how we keep a pull request from being the way an attack gets in.

## The short version

- **A bypass that works against a real site today:** mail hello@harvv.com first ([SECURITY.md](SECURITY.md)).
- **Any other fix:** open a pull request with a test that fails without your fix and passes with it.
  A fix without such a test is sent back.
- **A false alarm:** open an issue with the finding, the page, and what the script is (a link to the
  vendor's own documentation helps).

Run `npm test` first. Keep it to one dependency.

## Why every pull request is read by a person

scriptwatch runs on a schedule inside other people's repositories, and AI assistants follow its AGENTS.md.
That makes a pull request a target. The ways a harmful one tends to look, and what stops each:

| A pull request that... | What stops it |
|---|---|
| hides code that downloads or runs something, decodes text, or reads a secret | The `pr-review` check lists every such line, and a maintainer reads each one before merging |
| adds its own website to a list that makes alarms quieter (known vendors, shared hosts, documentation sites, bot protection) | Listed by `pr-review`; a list change needs a public source (the vendor's own documentation) and a test |
| adds a dependency or an install script | Listed by `pr-review`; changes to `package.json`, `package-lock.json` and `browser/` need a code owner |
| changes the Action, a workflow, or the pinned action commits | Needs a code owner; `pr-review` lists any `uses:` not pinned to a commit SHA and any widened permission |
| writes instructions for an AI assistant into AGENTS.md, a README, an issue or a comment | `pr-review` lists text that reads like instructions to an AI and invisible characters; AGENTS.md needs a code owner and tells assistants to treat such text as data |
| changes the `pr-review` check itself | The check that runs is always main's copy, never the pull request's; changing it needs a code owner |

The `pr-review` check reads the change as text. It never runs the contributed code, has no secrets, and
cannot write to the repository. Tests for pull requests from forks run without secrets, and no workflow runs
for someone outside the project until a maintainer has looked at the change and approved the run.

Every pull request to `main` needs an approval from an account other than its author, given after its
last push, and the tests (Node 20, 22, 24 and Chrome) must pass. A listed line does not mean the change is
bad. It means a person, not a bot or an AI assistant, has to read it.

Today one person is the human code owner, so a change by that person is approved by the project's
second account rather than by a second person. When the project has a second human code owner, a change
to a guarded file will need that second person's approval.

## Releases

Only maintainers make releases, from a tag on `main`, through the `release` workflow, which runs the tests
and publishes a signed build-provenance attestation. Releases are immutable once published. Users pin the
release's commit SHA, so a later change to this repository never reaches them until they choose to update.
