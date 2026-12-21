# Reporting a security problem

If you find a way to get a script past scriptwatch without a HIGH or CRITICAL finding, or a way for a page to harm the machine that runs it, report it privately in either of two ways. Please do not open a public issue for it first.

- **GitHub:** [Report a vulnerability](https://github.com/harvv-hq/scriptwatch/security/advisories/new) (the repository's private vulnerability reporting).
- **Email:** **hello@harvv.com** with "scriptwatch" in the subject.

Include the HTML (or a URL) and the command you ran. We reply within three working days, and a fix ships with a test that plants your case.

## Which versions get fixes

Fixes go into the newest release only (today the 0.4 line). There is no long-term support branch: upgrade by moving your pin to the newest tag, or run the newest release's `setup` command from the README, which rewrites the workflow for you.
