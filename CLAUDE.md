# Project priorities

- Secrets are keys and values in the encrypted database, next to the SSH and mcp-jack keys. `{{KEY}}` is replaced by the value in SSH commands and mcp-jack calls ([docs/OWNER-CLI.md](docs/OWNER-CLI.md#secrets-and-placeholders)). There is no separate or remote secret store. Registered applications use [docs/APP-CONTRACT.md](docs/APP-CONTRACT.md). Isolated helpers are not end-to-end readiness.
- Never expose secret values to model context, logs, argv, environment or plaintext staging files. Preserve the agreed cryptographic profiles and authorization boundaries.
- Owner-authorized exception: existing-vault startup may consume `--vault-password` or `SSJACK_VAULT_PASSWORD`. Never echo those values or forward them to child harness/MCP processes. This does not authorize other secret arguments, environment propagation, getters or plaintext staging. See docs/STARTUP-PASSWORD.md.
- Owner-authorized exception for debugging only: `--DANGER_ONLY_DEBUG_PASSWORD=VALUE`, with `SSJACK_DEBUG=true` in the environment, takes the real database password in argv. Use only a password the owner gives for this purpose; never guess it and never write it into files, commits or logs. See docs/DEBUG-MODE.md.

# Verification cadence

- Ordinary feature pushes and pull requests use automatic diff-based test selection. Do not add commit-message markers to choose individual test suites.
- At sprint completion, put `[ci:full]` in the pushed HEAD commit message to request the full gate instead of scoped checks. GitHub's `contains` comparison is case-insensitive; use this lowercase spelling consistently. Do not include the token incidentally in ordinary commit messages.
- Manual full verification remains available through Actions -> Full sprint CI -> Run workflow, or `gh workflow run ci.yml --ref <branch> -f source_ref=<commit-sha>`.
- A branch name alone does not request full verification. A pull request uses scoped checks; the commit token is evaluated for push events.
- Release still requires the full gate. Scoped CI success does not establish full readiness.
- Run tests, builds, lint and typechecks in public GitHub CI, not locally. Formatting is allowed. Watch each launched CI run with background `gh run watch <run-id> --exit-status` and consume its result.
