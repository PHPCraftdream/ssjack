# Security policy

## Project status

ssjack is development-stage, security-sensitive software. Its custom encrypted container is **not independently cryptographically audited**. Test coverage, a green CI run, and an AI source review are not a substitute for that assessment. No stable-version support window or guaranteed response/fix deadline is promised.

Read [AUDIT.md](docs/AUDIT.md) for the construction and known limits, [KEYS.md](docs/KEYS.md) for derivation/storage, and [BOOTSTRAP.md](docs/BOOTSTRAP.md) for the current single-channel memory-only bootstrap and key lifetimes.

## Report a vulnerability privately

Use GitHub's **Report a vulnerability** form:

https://github.com/PHPCraftdream/ssjack/security/advisories/new

Do not disclose an unpatched vulnerability in a public issue or pull request. If private reporting is temporarily unavailable, open only a minimal issue asking for a private contact, without vulnerability details or sensitive material.

A useful report includes the source commit/build version, affected platforms, the relevant trust boundary, a minimal reproduction with synthetic data, observed impact, and any proposed mitigation. Test only systems and credentials you own or are authorized to assess. Do not access another person's data, disrupt services, or publish working secrets to demonstrate a problem.

Never send private SSH keys, vault passphrases, real encrypted vaults, bootstrap tokens, environment dumps, or unredacted user/host details. Coordinate a safe reproduction instead. Report content may remain sensitive even when a file is encrypted.

## Important limits

- The four Argon2id calls and 1000 data encryptions do not add entropy to a weak password or establish 1000-fold password-guessing resistance. The outer GCM tag checks candidate masters.
- The single-use bootstrap environment is a bearer capability. Theft before attachment can race the intended bridge. This is not strong isolation from a targeted same-user process, administrator, debugger, or compromised harness.
- Other local processes can occupy the keeper's unauthenticated handshake slots before the bridge attaches. The bridge retries for a bounded time before sending its token; a persistent local process can still prevent attachment (denial of service only).
- On Linux a keeper started with `SSJACK_VAULT_PASSWORD` makes itself non-dumpable, so ordinary same-user processes cannot read its initial environment. macOS and other Unix systems have no such restriction, and a `--vault-password` value stays visible in argv for the whole session on every platform. See [docs/STARTUP-PASSWORD.md](docs/STARTUP-PASSWORD.md).
- On Windows the harness is started with `NoDefaultCurrentDirectoryInExePath=1`, and startup refuses a project root that holds an `ssjack` `.exe`, `.cmd`, `.bat` or `.com` other than the running binary. This does not protect against other programs planted in directories that are on PATH.
- Cancelling or timing out a registered application does not guarantee that its local child processes stop.
- Output masking replaces exact known literals, so it can confirm a guess. A model or harness that can run commands may print a list of candidates and learn from the `[REDACTED]` marker which one is stored, including credentials of other servers and human-only accounts held by the same database. This is practical only for short or guessable values; there is no rate limit or match-count limit. Use long random SSH, proxy and MCP passwords and application values. The owner forms warn about weak values but do not block them.
- Remote MCP results are masked with the current session output snapshot, including JSON-escaped, URL, base64 and hex spellings of the selected connections' credentials, structured-content numbers and tool-schema numbers. Tool metadata is masked again with the current known values on every `tools/list`, and a tool that cannot be re-checked is omitted; text already delivered to the model or cached by the client cannot be withdrawn. This remains known-literal masking: split or otherwise transformed values, and numbers rounded during upstream decoding, are not detected. Credential-bearing remote MCP upstreams are refused while `GODEBUG` enables `http2debug`.
- mcp-jack enrollment does not send the one-time invite code. The request carries a signature made with a key derived from the code, over the audience, the new key id, the name and the time, so a process that holds the gateway's loopback port cannot redeem the invite with another key. The gateway proves its identity only in the enrollment response, so such a process can still see the audience, name and public key, or make the outcome uncertain. The gateway must be built from a mcp-jack version with the same protocol: older ones refuse the request, and there is no fallback that sends the code. After an uncertain outcome remove the reported key if it was registered and revoke the invite if it is still unused. See [docs/MCP-JACK-CLIENT.md](docs/MCP-JACK-CLIENT.md).
- `--DANGER_ONLY_DEBUG_PASSWORD` is for debugging only and works only with `SSJACK_DEBUG=true`, which guards against accidental use, not against a program that sets it. The option puts the database password in argv, where every local process, including a harness or model started through ssjack, can read it and then open the whole database. It also lets a script answer confirmations that otherwise need a person. See [docs/DEBUG-MODE.md](docs/DEBUG-MODE.md).
- RAM-only application handling does not prevent OS swap, dumps, hibernation, environment capture, or internal runtime copies.
- Usage labels are accident guards, not server-side authorization. An account with unrestricted sudo grants root-equivalent access.
- Server host keys must be verified independently. Do not bypass a mismatch, enable automatic trust, or weaken existing authorized-key options to make a test pass.
- Cooperative locks, file revision checks, and backups do not provide an atomic whole-system rollback or protection against another root process.
- Rollback of the database file is not detected. Anyone who can write to its directory can restore an older copy made under the same secret, which re-activates revoked approvals and replaced server pins without a warning.
- Automatic copies beside the database keep their earlier secret. After a suspected compromise, replace the SSH keys, passwords, proxy and MCP credentials and the application-store passphrase; changing the vault secret is not enough.
- File transfer is not a sandbox. `remote_download` writes remote bytes to the transfer root without masking known secrets, so a harness that can read the root can read them. Control-entry refusals are defense in depth; local download staging and publication remain path-based and can be raced by a local process that can write inside the root. Use dedicated transfer roots and keep the vault and any application store outside them. See [docs/FILE-TRANSFER.md](docs/FILE-TRANSFER.md).
- A forward text-adapter grant without `template_sha256` trusts the recipient to choose where each approved secret is placed in the target, including places the application publishes or executes. A reverse copy withholds text when a required reference is missing or a value known to the keeper would remain, but it cannot recognize unknown, unbound, re-encoded or derived secrets. A reverse copy with no replacement is refused, and `received` does not certify that unrecognized secrets are absent. A v2 reverse stream releases no bytes until every final check has passed; an interrupted transfer of a checked result can leave a partial reference-only prefix, which is never a completed copy. The approved remote command controls the permissions and atomicity of the written file.
- SHA-256 from a publisher's release checks integrity relative to that publisher, not an independently signed trust chain. Releases also carry GitHub artifact attestations; verify them with `gh attestation verify` as described in [docs/INSTALL.md](docs/INSTALL.md#verifying-a-downloaded-release). An attestation shows which repository workflow and commit built a file; it does not show that the source is safe or protect against a compromised repository owner. Review the source and commit.

Security fixes may require a new keeper/harness session. No release, key rotation, password change, or retirement of an older copy happens merely because source was updated.
