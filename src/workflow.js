'use strict';
// The workflow setup writes. Two jobs: 'record' (only when you run it by hand
// and choose record or accept) may commit the lock file; 'check' (the
// schedule) can read your repository and nothing more, and keeps no git
// credentials on disk. Every action is pinned to a commit SHA.
const WORKFLOW = (lock, o, self) => {
  const { uses } = require('./pins');
  const sw = `harvv-hq/scriptwatch@${self.ref}${self.pinned ? ` # v${self.version}` : ''}`;
  const opts = `          lock: ${lock}${o.browser ? '\n          browser: true' : ''}${o.strict ? '\n          strict: true' : ''}${o.compareAgents ? '\n          compare-agents: true' : ''}`;
  const pages = (o.pages || []).map(p => `            ${p}`).join('\n');
  return `# Written by scriptwatch setup: tells you when a script on these pages changes.
# Docs: https://github.com/harvv-hq/scriptwatch   What a finding means: https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=workflow
# GitHub starts scheduled jobs late (often hours apart); a failed run emails you.
${self.pinned ? "# Every 'uses:' is pinned to a commit SHA on purpose." : `# scriptwatch is pinned to the release tag v${self.version}, which cannot be moved; scriptwatch setup writes its commit SHA instead.`} Never change one to @v0 or @main,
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
      - uses: ${uses('actions/checkout')}
      - uses: ${sw}
        with:
          mode: \${{ inputs.action }}
          reason: \${{ inputs.reason }}
${pages ? `          pages: |\n${pages}\n` : ''}${opts}
  check:
    needs: record
    if: always() && (needs.record.result == 'success' || needs.record.result == 'skipped')
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: ${uses('actions/checkout')}
        with:
          ref: \${{ github.ref_name }}
          persist-credentials: false
      - uses: ${sw}
        with:
${opts}
          # Each of these is off while it is empty. Set them in Settings > Secrets and variables > Actions.
          webhook: \${{ secrets.SCRIPTWATCH_WEBHOOK }}                # Slack, Discord or Teams
          reports-url: \${{ vars.SCRIPTWATCH_REPORTS_URL }}           # your reports serve receiver's /summary address
          reports-token: \${{ secrets.SCRIPTWATCH_READ_TOKEN }}
`;
};

module.exports = { WORKFLOW };
