# Contributing

Found a way to get a skimmer past scriptwatch? That is the most useful thing you can send.

- **A bypass:** if it works against a real site today, mail hello@harvv.com first (see [SECURITY.md](SECURITY.md)).
  Otherwise open an issue with the smallest page that shows it.
- **A fix:** add the bypass as a row in `test/attacks.test.js` or `test/review.test.js` first and check that it
  fails, then fix it, then check that the unchanged page still raises nothing. A fix without a test that
  fails without it will be sent back.
- **A false alarm:** open an issue with the finding and what the script was. A new shared host or a
  documentation host is usually a one-line change in `src/index.js` (`SHARED`, `DOC_HOSTS`).

Run `npm test` before you open a pull request. The browser tests run when Puppeteer is installed
(`npm install --no-save puppeteer`). Keep it to one dependency.
