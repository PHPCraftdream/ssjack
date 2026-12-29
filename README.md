# ssjack

[![CI](https://github.com/PHPCraftdream/ssjack/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/PHPCraftdream/ssjack/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/PHPCraftdream/ssjack?logo=go)](go.mod)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)](docs/INSTALL.md)
[![Status](https://img.shields.io/badge/status-experimental-orange)](#security-boundaries)

**Native SSH, an encrypted server/secret directory, and explicitly scoped access for coding agents.**

ssjack is a Go SSH client, credential manager, Bubble Tea terminal interface,
key utility, and MCP keeper. SSH runs inside ssjack: a harness receives neither
SSH private keys/passwords nor the database master. An agent names a secret by its
key and never reads the value; unrestricted SSH output is **not** secret-safe.

> **Experimental, security-sensitive software.** The custom encryption composition
> is not independently audited. Passing CI is regression evidence, not security
> certification, a published release, or proof that an application adopted a config.

[Install](docs/INSTALL.md) · [All capabilities and documentation](docs/README.md) ·
[Credential guide](docs/VAULT.md) · [Security](SECURITY.md)

## Capabilities

| Area | Available behavior |
| --- | --- |
| Encrypted directory | Named servers with stable IDs; multiple named SSH accounts per server; key **or** login/password authentication; verified host-key pins, shared SOCKS5/HTTP CONNECT proxy settings and per-account usage/policy. |
| Interactive terminal | Explicit `--interactive` Bubble Tea connection picker, manual credential entry, server/account edits, global/server-local secrets, exports, imports, pending-change recovery. One database unlock per owner session. |
| Connection choice | No automatic connection, even for one point. Enter selects human SSH; management stays reachable in an empty database. Named startup selectors are also available. |
| Persistence | Validated RAM edits, ordered encrypted background saves, visible save/error state, explicit retry/recovery, fresh nonces and unchanged data-encryption layers. |
| Storage and recovery | Direct directory-schema creation, independent container upgrade, encrypted backups, verified restore, password changes, and recovery copies. |
| Keys and trust | Derived Ed25519 generation, key import/encrypted OpenSSH export, public-key output/install instructions, explicit server-pin replacement, SSH policy and two-phase key rotation. |
| Native SSH | Human PTY shell with terminal resize; no external SSH client or forwarded SSH agent. `check` verifies pins/authentication without a remote command. |
| Coding-agent access | Only the SSH accounts, MCP connections and secrets you mark in a list at the start; the choice is remembered ([docs](docs/SESSION-CHOICE.md)). Pinned loopback TLS, single-use bootstrap, bounded `remote_*` jobs, read/cancel, compatible project-local command/result cards. |
| Application operations | Opt-in registration of applications that ship an `ssjack-app.json` descriptor, and finite `app_*` jobs; optional fixed Incus route. This remains trusted shell-capable application code, not a sandbox. |
| Secrets | A key and a value in the same encrypted database as the SSH and mcp-jack keys, global or for one server. `{{KEY}}` in an agent's SSH command or mcp-jack call becomes the value just before sending ([docs](docs/OWNER-CLI.md#secrets-and-placeholders)). |
| Credential commands | `ssjack cred` lists, sets, imports, exports and deletes SSH accounts, mcp-jack keys, secrets and other MCP credentials ([docs](docs/OWNER-CLI.md#all-credentials-ssjack-cred)). |
| Declarative slice | Separate Linux/amd64 root-granted synthetic metadata path. The general declarative driver/enrollment contract remains a proposal. |
| Distribution | Windows/Linux/macOS installers, verified release/local candidates, embedded build identity and third-party license notices. |

The database-password holder owns its contents. Multiple SSH accounts do **not**
create a multi-owner RBAC system. Credentials and secret values are stored only in
the encrypted database.

## Remote MCP servers through mcp-jack

[MCP](https://modelcontextprotocol.io) is the protocol by which coding agents call tools.
[mcp-jack](https://github.com/PHPCraftdream/mcp-jack) is a protocol and SDKs (Go, Rust,
TypeScript) around it:

- every request is signed with the Ed25519 key of its user, every answer with the key of the server;
- the server keeps the list of users, and an unknown key gets nothing;
- both sides can encrypt calls and answers end to end, so plain `http` works between
  computers without a certificate or a tunnel.

Its combination of standard algorithms has had no independent review. A server has mcp-jack
built in through one of its SDKs, or stands behind the `jack gateway` command (Linux, macOS).

ssjack keeps your key in its encrypted database and signs the calls itself. The agent uses the
server's tools and never sees the key.

### Connect to a server

First create a database: `ssjack vault init`, or `ssjack vault init --no-ssh` without SSH
accounts. The administrator of the server gives you its address, its audience, its public key
file (`server.public.json`) and one of three things:

```sh
# 1. An invite file: the key is created here, only its public part leaves your computer.
ssjack jack enroll --server pc --account agent --create --invite-file invite --admin false \
  --url http://192.0.2.10:3000/mcp --audience process-jack --server-public server.public.json

# 2. A credential file: it already holds the address, the audience and the server key.
ssjack jack import --server pc --account agent --create --key-file agent.credential

# 3. Nothing: create a key and send agent.public.json to the administrator.
ssjack jack keygen --server pc --account agent --create --public-file agent.public.json \
  --url http://192.0.2.10:3000/mcp --audience process-jack --server-public server.public.json
```

In PowerShell write each command on one line. Delete an invite or credential file
afterwards: it is not encrypted.

### Use it

```sh
ssjack jack whoami --server pc --account agent   # who am I for the server?
ssjack jack tools --server pc --account agent    # what may I call?
ssjack jack call --server pc --account agent --tool pj_status
ssjack run claude                                # mark pc/agent in the list
```

A connection can also join a session that is already running, without a restart:
`ssjack session attach --server pc --account agent` from another terminal
([details](docs/SESSION-CHOICE.md#change-the-connections-without-a-restart)).

In the session the agent has the server's tools; ask in plain words, such as "Which processes
on pc are not ready, and why?" or "Restart web and show its last log lines." The tools whose
names start with `pj_` belong to a Process Jack server; `jack tools` shows what yours
offers. All commands: [docs/OWNER-CLI.md](docs/OWNER-CLI.md#remote-mcp-jack-servers-ssjack-jack).

## Secrets the agent does not see

```sh
ssjack cred set secret --name DB_PASSWORD   # typed at a hidden prompt
ssjack run claude                           # mark DB_PASSWORD in the list
```

The agent writes the name in braces, for example in an SSH command
`PGPASSWORD={{DB_PASSWORD}} psql -h db -c 'select 1'`, and ssjack puts the value in just
before sending. A command that prints the value in another form still shows it. See
[secrets and placeholders](docs/OWNER-CLI.md#secrets-and-placeholders).

## Start with the terminal menu

Run from the application working directory. The default database is
`.ssh/credentials.ssjack.ktav` **relative to that directory**, not automatically
relative to your home or the executable. `--vault FILE` selects another file.

If that directory is inside a Git project, never commit the database or its recovery
copies (`*.ssjack.ktav`). `vault init` warns about this but does not edit
`.gitignore`; see [Inside a Git project](docs/VAULT.md#inside-a-git-project).

For a new installation, create the parent directory and initialize the directory
database directly with verified server pins:

```sh
mkdir .ssh    # if there is none yet
ssjack vault init --generate-key
ssjack --interactive
```

`vault init` prompts for an existing remote login and independently verified server
public-key file. It does not create users, grant sudo or discover trust. Omit
`--generate-key` to import an existing key. Generated private bytes stay encrypted;
only the public key and installation instructions are printed after save.

Existing-vault startup can optionally use `SSJACK_VAULT_PASSWORD` or the global
`--vault-password VALUE` option instead of the hidden prompt. **These sources can
expose the password through environment/process inspection or shell history.**
See [precedence, cleanup and limits](docs/STARTUP-PASSWORD.md). Stored credentials
and action confirmations remain separate hidden terminal input.

In the menu:

- Press **Enter** on a connection point to connect; showing or focusing one never connects.
- Open **Servers** to add/edit a server or its SSH accounts. **[Edit SSH proxy]**
  sets shared Direct/SOCKS5/HTTP CONNECT routing; see [proxy settings and wire-auth limits](docs/PROXY.md).
- For password authentication, enter the password in the hidden credential field.
  For key authentication, select an existing private-key file; direct multiline
  private-key paste is not implemented.
- Use **Global secrets** or a server's **Server secrets** for explicit scopes.
  Values are kept in this database; nothing else has to be set up.
- Use **Export all credentials and values** or scoped export from server/account/global pages.
- Use **Import credentials and values** for archive inspection, preview and exact `IMPORT` confirmation.
- Use arrows, Tab/Shift+Tab, Escape and the Apply/Cancel buttons. Exit waits for saves;
  unresolved persistence errors are not silently discarded.

Only `--interactive` opens the menu. Missing commands and terminal detection do not.
After a supported SSH handoff the menu resumes without another database unlock.
If terminal input cannot be released, ssjack closes safely rather than starting a
competing reader; Windows VT consoles may require restarting ssjack after SSH.

See [the menu guide](docs/OWNER-MENU.md) for exact fields and limits.

## Run one owner action with parameters

Use `owner ACTION` instead of navigating the menu. Metadata may be supplied as
parameters; the database unlock happens once, then missing fields and secrets
are entered in the same Bubble Tea forms. Supplied fields are read-only. Apply,
import preview and exact confirmations remain explicit; success waits for saving.

```sh
ssjack owner add-server --name production --address host.example:22 --login deploy --auth password
ssjack owner edit-proxy --server production --type socks5 --address proxy.example:1080
ssjack owner add-secret --scope global --name token
ssjack owner export --scope server --server production --destination owner.zip
ssjack owner import --file owner.zip
```

Passwords, values and confirmations have no argv/environment options. Each command
exits after one action; `--interactive` retains a session for multiple operations
and RAM-only import recovery. See [all owner actions and scope rules](docs/OWNER-CLI.md).

## Current database format

`vault init` creates directory payload schema v2 directly. The first server keeps
the selected profile name (`main` by default) and contains an account named `main`.
Existing directory databases need no conversion. Startup and installation never
rewrite a database automatically. Payload schema and encrypted container version
are independent; `vault upgrade` concerns only the outer container.

## Select a connection without the menu

```sh
ssjack --server production --account operator ssh
ssjack --server production --account automation run claude -c
ssjack --server production --account operator check
ssjack --interactive --server production --account operator
```

Names are exact and case-sensitive. A server without `--account` is accepted by
non-menu connection commands only when it has exactly one account; ambiguity and
unknown names refuse. Menu selectors only focus a page, never connect automatically.
`-p NAME` / `--profile NAME` selects a credential-record ID and defaults to `main`;
it cannot be combined with `--server`. Use the menu for directory edits.

Global flags precede the command. After `run HARNESS`, all arguments belong to the
harness, including `--help`. A normal SSH or harness invocation unlocks its selected
credentials once and, before a harness starts, lets you [choose what it may use](docs/SESSION-CHOICE.md); the separate owner menu retains one RAM session across edits.

## Export, import, backups and maintenance

Owner export is a ZIP containing the **selected credentials, settings and actual
secret values**, not just refs. It is encrypted by default. Plaintext export
requires exact `EXPORT PLAINTEXT`, uses exclusive protected output, and is an
intentional final artifact. Import accepts both formats, uses RAM-only inspection,
shows metadata/conflicts and requires exact `IMPORT`. No silent overwrite or
merge by endpoint/name occurs.

An import is applied as one change: either all of it is saved or nothing.
To move a single credential use `ssjack cred export` and `ssjack cred import`.

For whole-database recovery and key maintenance:

```sh
ssjack vault backup backups/before-maintenance.ssjack.ktav
ssjack vault check backups/before-maintenance.ssjack.ktav
ssjack vault restore backups/before-maintenance.ssjack.ktav
ssjack vault passwd
ssjack -p main key public
ssjack -p main key import existing-key.pem
ssjack -p main key export new-encrypted.openssh
ssjack -p main hostkey show
ssjack -p main hostkey replace independently-verified-server.pub
ssjack -p main policy show
ssjack -p main policy edit
ssjack -p main rotate
ssjack doctor
```

Create destination directories first. Private-key OpenSSH exports need a distinct
passphrase and are not equivalent to the custom encrypted database backup.
Rotation is key-only, retains old remote keys and requires explicit approval before
remote addition. `doctor` is local/read-only; host-key replacement is never TOFU.
See [the full credential guide](docs/VAULT.md). Applications you register are
described in [their contract](docs/APP-CONTRACT.md).

## Security boundaries

Stored credentials retain **four sequential Argon2id operations, each 1 GiB,
followed by 1000 nested AES-256-GCM data encryptions**. Retained session keys avoid
repeating the KDF on every edit, not the 1000 encryption layers. Fresh nonces are
used on saves. This composition is not independently audited; 1000 layers do not
imply 1000-fold password resistance because the outer GCM tag is a candidate-secret
oracle. Keep strong passwords and encrypted recovery copies.

Root, the same OS user, trusted application code, debuggers, swap and dumps are
not isolated by ssjack. Memory clearing is best-effort within Go and the OS.
The primary bridge uses numeric loopback, pinned TLS 1.3 and a single-use child
bootstrap capability; it is not an OS firewall. Full `remote_*` and registered
`app_*` operations can execute broad commands and expose remote values in output.
`human`/`agent` usage is accident prevention, not server-side privilege enforcement.
Only separate server accounts, permissions and isolation establish least privilege.

The declarative runtime is Linux/amd64 only. General driver enrollment, universal restricted execution,
OpenClaw/provider adoption, automatic server hardening and secret discovery are
not implemented by these narrow paths. See [SECURITY.md](SECURITY.md),
[the audit scope](docs/AUDIT.md) and [the capability map](docs/README.md).

## Installation, verification and support

Install the latest [release](https://github.com/PHPCraftdream/ssjack/releases). Until the
first one is published, build this checkout as shown below.

Linux and macOS:

```sh
curl -fsSLO https://github.com/PHPCraftdream/ssjack/releases/latest/download/install.sh
less install.sh    # read it before you run it
sh install.sh
```

Windows, in PowerShell:

```powershell
Invoke-WebRequest -UseBasicParsing https://github.com/PHPCraftdream/ssjack/releases/latest/download/install.ps1 -OutFile install.ps1
Get-Content .\install.ps1    # read it before you run it
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The script downloads the binary for your system and checks its SHA-256. It needs no administrator
rights, unless ssjack is already installed in a directory that only an administrator may change.
Open a new terminal afterwards; [the details](docs/INSTALL.md#install-a-release).

The repository root also includes build-and-install entry points for all supported OSes:

```sh
sh ./build.sh                         # Linux/macOS; default /usr/local/bin
```

```powershell
.\build.ps1                          # Windows; current-user global PATH installation
```

They build this checkout with the local Go toolchain required by `go.mod`, embed
its commit, hash the native candidate and delegate publication to the verified
installer. No automatic elevation, process termination or database migration.
Use `--install-dir` / `-InstallDir` for an explicit destination and see
[installation permissions and source trust](docs/INSTALL.md#build-this-checkout-and-install-globally).

The installers also accept published release assets or an explicit local CI
artifact plus SHA-256. Source/CI acceptance alone does not update binaries or
create a release. Running processes retain their old code. Use a reviewed source
revision; `@latest` is not a stability promise.

Tests, builds and application acceptance run in public GitHub CI; local formatting
alone does not prove behavior. The matrix includes Linux/macOS/Windows, race tests,
real production-KDF fixtures, real Bubble Tea terminals and synthetic SSH peers.
The results for every revision are on the
[Actions page](https://github.com/PHPCraftdream/ssjack/actions). A green run speaks for its
own source revision only.

```sh
ssjack help
ssjack help --interactive
ssjack help cred
ssjack help vault init
ssjack --version
ssjack --licenses
```

[Architecture](SSJACK.md) · [SSH interoperability](SSH.md) · [Release contract](docs/RELEASES.md) ·
[Contributing](CONTRIBUTING.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [UI plugin](plugins/ssjack-ui/README.md)

Never attach real vaults, passwords, private keys or tokens to issues. Report
vulnerabilities through [SECURITY.md](SECURITY.md).

## License

Project-owned code and documentation: **MIT OR Apache-2.0**. See [LICENSE](LICENSE),
[LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE).
Dependencies retain their own terms in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md);
`ssjack --licenses` prints embedded notices without unlocking the database.
