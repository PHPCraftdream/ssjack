# ssjack capability and documentation map

This index describes the current implementation, not every proposed protocol.
Start with [the README](../README.md), [installation](INSTALL.md) and
[the credential guide](VAULT.md). Built-in `ssjack help` is available without
opening a database; global flags precede commands.

## Choose the right surface

| Goal | Entry point | Guide |
| --- | --- | --- |
| Run one owner action with parameters | `owner ACTION [OPTIONS]` | [Owner CLI and shared forms](OWNER-CLI.md) |
| Let an agent use the tools of a remote server | `jack enroll\|import\|keygen`, then `run HARNESS` | [mcp-jack in the README](../README.md#remote-mcp-servers-through-mcp-jack) |
| Choose a human SSH connection, even a single one | `ssjack --interactive` | [Owner menu](OWNER-MENU.md) |
| Manually add/edit servers, accounts and passwords | Servers → Add server / server → Add SSH account | [Directory model](NAMED-DIRECTORY.md) |
| Route a server through SOCKS5 / HTTP CONNECT | Servers → SERVER → Edit SSH proxy | [Proxy configuration and wire-auth limits](PROXY.md) |
| Select a named SSH account without menus | `--server NAME --account NAME ssh`, `check`, `rotate`, `run` | [Named startup](NAMED-STARTUP.md) |
| Choose SSH accounts, MCP connections and secrets for a harness | `run HARNESS` | [Session choice](SESSION-CHOICE.md) |
| Use a stable credential-record ID | `-p PROFILE` / `--profile PROFILE` (default `main`) | [Credentials](VAULT.md#default-profile-selection) |
| Import old plaintext SSH metadata | `vault migrate LEGACY_FILE` | [Legacy metadata](VAULT.md#legacy-metadata-migration-boundary) |
| Upgrade the encrypted outer container | `vault upgrade` | [Container upgrade](VAULT.md#explicit-container-format-upgrade) |
| Back up/verify/restore the entire database | `vault backup FILE`, `vault check FILE`, `vault restore FILE` | [Recovery](VAULT.md#backup-verification-and-restore) |
| Change the database password | `vault passwd` | [Credential guide](VAULT.md) |
| Generate/protect standalone key containers | `--generate-key FILE`, `--protect-key FILE --key-output NEW_FILE` | [Keys](KEYS.md) |
| Generate a key inside a profile | `vault init --generate-key`, `add --generate-key` | [In-database generation](VAULT.md#generate-a-key-while-creating-a-profile) |
| Print/import/export an SSH key | `key public`, `key import FILE`, `key export FILE` | [Key interoperability](VAULT.md#keys-and-interoperability) |
| Inspect/change SSH negotiation settings | `policy show`, `policy edit` | [SSH policy](VAULT.md#encrypted-ssh-policy) |
| Inspect/replace verified host keys | `hostkey show`, `hostkey replace FILE` | [Server pins](VAULT.md#server-identity-pins) |
| Rotate a key through verified remote installation | `rotate` | [Two-phase rotation](VAULT.md#two-phase-key-rotation) |
| Diagnose local setup / test SSH authentication | `doctor` / `check` | [Diagnostics](VAULT.md#diagnostics) |
| Launch a coding harness with one selected credential | `run HARNESS [ARGS...]` | [Bootstrap](BOOTSTRAP.md), [architecture](../SSJACK.md) |
| Register finite application operations | `--app DIR [--app-route incus:C:U] run HARNESS` | [Application contract](APP-CONTRACT.md) |
| Set, import, export, delete or list any credential | `cred list`, `cred set`, `cred import`, `cred export`, `cred delete`, or the owner menu | [All credentials](OWNER-CLI.md#all-credentials-ssjack-cred) |
| Give an agent a secret it does not see | Store it under a key, let the agent write `{{KEY}}` | [Secrets and placeholders](OWNER-CLI.md#secrets-and-placeholders) |
| Export selected credentials/settings/actual values | Export menu: all/server/account/global plus explicit MCP accounts | [Archive format](OWNER-EXPORT-FORMAT.md) |
| Import an owner export without overwriting entries | Import menu → inspect → preview → exact `IMPORT` | [Import lifecycle](OWNER-MENU.md#owner-import) |
| Use the narrow synthetic declarative metadata path | `declarative setup|register|revoke|run` | [Authority](declarative/authority.md) |
| Build this checkout and install globally | Root `sh ./build.sh` (Linux/macOS), `.\build.ps1` (Windows) | [Build/install permissions](INSTALL.md#build-this-checkout-and-install-globally) |
| Inspect build provenance and license notices | `--version`, `--licenses` | [Releases](RELEASES.md), [licenses](LICENSE-COMPLIANCE.md) |

`mcp`, `hook` and `install-hooks` are bridge/compatibility endpoints, not ways to
supply database passwords or grant access. Ordinary launches install the embedded
project-local UI plugin when supported. [UI source and compatibility](../plugins/ssjack-ui/README.md).
[Mods, plugins and hooks: security review](review/CLAUDE-CODE-MODS-SECURITY.md).

## What the boundaries mean

- **Owner administration:** the database-password holder owns the directory and
  its secrets. No multi-owner RBAC or automatic user provisioning.
- **Platform:** core SSH/credential/menu functionality targets Linux, macOS and
  Windows, secrets included. A Windows VT console that cannot
  release SSH stdin fails closed and requires a restart rather than menu resume.
- **Persistence:** one unlocked owner RAM session, ordered encrypted autosave and
  explicit recovery of a failed save. An archive import is one change: all of it
  is saved or nothing.
- **Import:** existing encrypted or deliberate plaintext export ZIPs; strict
  bounds; metadata-only preview; no silent merge/overwrite; fresh MCP identities. MCP directories use archive manifest v2 while legacy archives
  without MCP retain v1; vault schema remains v2. MCP selection is explicit and
  opt-in; older archive readers refuse MCP-containing archives. Unsupported
  selected values refuse rather than silently dropping data.
- **MCP:** full `remote_*` / registered `app_*` can expose command output. They are
  not restricted declarative execution or universal secret redaction.
- **Crypto:** four independent sequential Argon2id derivations, each 1 GiB/t1/p1,
  and 1000 actual AES-256-GCM data layers; no independent audit or 1000-fold
  password-strength claim. [Audit scope](AUDIT.md).

## Protocol and design references

[mcp-jack](https://github.com/PHPCraftdream/mcp-jack) signs every MCP request and answer
and can encrypt them end to end. How to use it: [the README](../README.md#remote-mcp-servers-through-mcp-jack)
and [all commands](OWNER-CLI.md#remote-mcp-jack-servers-ssjack-jack).
[mcp-jack client design](MCP-JACK-CLIENT.md)

[Declarative specifications](declarative/README.md) describe a broader proposed
contract than the implemented synthetic slice. The enrollment/policy/identity flags
load partial metadata descriptors; they do not enable a general driver or secret
resolver. [Lifecycle](declarative/lifecycle.md) and [driver](declarative/driver.md)
requirements must not be advertised as complete runtime behavior.

Documents named `TASK…`, `…DRAFT…`, review packages, proposal documents and checkpoints
retain historical or design context. Prefer current operator guides and exact-source
CI receipts when deciding what is available. No automatic OpenClaw/provider adoption,
continuous synchronization, server hardening or discovery of unknown secrets is supplied.

## Verification and distribution

[CI policy](CI.md) separates ordinary scoped checks from the full sprint gate.
Tests/builds/application smoke belong in GitHub CI, not an implicit local command.
[Code layout rules](LAYOUT.md) (file and folder size limits) are reported by CI.
The results for every revision are on the
[Actions page](https://github.com/PHPCraftdream/ssjack/actions). A green run does not
publish a release or migrate an operator's data. [Install](INSTALL.md), [release trust](RELEASES.md), [security reporting](../SECURITY.md).
