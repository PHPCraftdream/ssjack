# Parameterized owner commands

`ssjack owner ACTION [OPTIONS]` runs one owner-menu operation without navigating
the full menu. It requires a trusted input/output terminal and directory payload
schema v2. It requests the database password once, opens the same Bubble Tea form
as the menu, then waits for encrypted persistence and exits. It does not enter the
connection picker afterward. Use `--interactive` for a retained multi-action session.

Only metadata belongs in parameters. Passwords, application values, raw private
keys, store unlock secrets and exact confirmations have no argv or environment
option. A private-key **file path** is metadata, not inline private-key content.
The passphrase of an encrypted key file has no option either (see
[private-key files](#private-key-files)).
Missing fields remain editable in the form; supplied fields are read-only and
skipped by Tab/Shift+Tab. Apply is still explicit. Escape, Ctrl+C and Cancel abandon
an unsubmitted form. A failure after submission may follow effects: inspect
persistence and pending recovery rather than automatically retrying.

Forms pin the database revision from the same snapshot as their displayed metadata.
A stale Apply refuses before changing the directory or publishing queued owner work.
Directory edits also refuse while the owner worker is busy, preserving the scope of
an admitted export/import/link operation. Explicit import cancellation remains
revision-checked and does not roll back effects already committed.

If a keeper owns this database, the helper attaches through authenticated native
IPC after its own single unlock. Only a proven absent endpoint permits exclusive
standalone control. Unsafe, busy, unauthenticated or uncertain endpoints never
trigger standalone fallback. Successful helper exit flushes and detaches its peer,
not the keeper. Human SSH from the interactive picker captures the exact displayed
saved revision; later owner edits do not change that already captured human connection.
In ordinary full-mode version-2 startup, new non-proxied SSH jobs can instead
refresh credential-only changes from the saved owner revision; each admitted job
and its existing connections remain frozen. See the live SSH credential-refresh
notes in [OWNER-IPC-PROTOCOL.md](OWNER-IPC-PROTOCOL.md).

## Syntax and selectors

```sh
ssjack --vault DATABASE owner ACTION --option VALUE
ssjack --vault DATABASE --server production --account operator owner edit-account --login operator
```

Global options precede `owner`; action options follow `ACTION`. Global
`--vault`, `--server`, `--account` and `--vault-password` are supported here.
The database unlock password alone can also come from `SSJACK_VAULT_PASSWORD`;
see [startup password risks and precedence](STARTUP-PASSWORD.md). This does not
supply form credentials or confirmations and does not remove the TTY requirement.
Do not combine with `--interactive`, `--profile`, keeper modes or a harness.
Duplicate options, conflicting selectors, unknown options and secret/confirmation
options refuse before unlock. Names are exact and case-sensitive.

Existing server/account selectors are required where indicated. For new accounts,
`--account` names the account to create, not an existing login to select. Secret
scope is always explicit: `--scope global`, or `--scope server --server NAME`.
There is no global fallback or ambiguous account inference in owner commands.

## Actions and metadata options

| Action | Selection | Optional form parameters |
| --- | --- | --- |
| `add-server` | New database entry | `--name`, `--address`, `--account`, `--login`, `--auth key\|password`, `--key-file`, `--usage both\|human\|agent`, `--host-keys` |
| `rename-server` | `--server NAME` | `--name` |
| `edit-server` | `--server NAME` | `--address`, `--host-keys` |
| `add-account` | `--server NAME` | `--account`, `--login`, `--auth`, `--key-file`, `--usage` |
| `edit-account` | `--server NAME --account NAME` | `--login`, `--auth`, `--key-file`, `--usage` |
| `edit-proxy` | `--server NAME` | `--type direct\|socks5\|http`, `--address`, `--login` |
| `add-secret` | Explicit secret scope | `--name` |
| `edit-secret` | Explicit secret scope and `--secret NAME` | Value entered only in the form |
| `remove-secret` | Explicit secret scope and `--secret NAME` | Exact `REMOVE` entered only in the form |
| `import-secret` | Explicit secret scope | `--name`, `--file` |
| `export-secret` | Explicit secret scope and `--secret NAME` | `--destination` |
| `export-ssh` | `--server NAME --account NAME` | `--destination` |
| `remove-account` | `--server NAME --account NAME` | None; exact `REMOVE` entered only in the form |
| `remove-server` | `--server NAME` | None; exact `REMOVE` entered only in the form |
| `import-jack-key` | Database | `--mcp-server`, `--mcp-account`, `--file`, `--ssh-server`, `--ssh-account`, `--encryption` |
| `edit-jack-encryption` | `--server NAME --account NAME` (remote MCP server/account) | `--encryption` |
| `export-jack-key`, `export-mcp-credential` | `--server NAME --account NAME` (remote MCP server/account) | `--destination` |
| `export` | `--scope all\|global\|server\|account\|mcp` (default `all`) | `--destination`, `--format encrypted\|plaintext`, `--mcp-accounts ID[,ID…]` |
| `import` | Whole archive | `--file` |
| `pending` | Database | `--action retry-db\|resume-import\|abort-import` |
| `rotate-key` | Existing `--server NAME --account NAME` | `--recover`; `--recover --cancel-prepared`; `--recover --abandon` (local close of a journal stuck after an attempted add); `--retire-old` (separate exact-confirmed removal of the old remote key after completion); `--archive-completed` (separate exact-confirmed preservation) |

Server/account export scopes require `--server`; account scope also requires
`--account`. They include the selected server's local values but not global
values. Global scope exports only global values. `--mcp-accounts` explicitly adds
selected stable MCP account IDs to any legacy scope; blank excludes MCP. MCP-only
export requires `--scope mcp --mcp-accounts ID[,ID…]` and does not require an SSH
server. The IDs are chosen from the shared form's revision-bound snapshot, which
lists account IDs, names, authentication types, endpoints and enabled flags; there
is no implicit all-MCP selection. Default export is encrypted.
Plaintext still requires the disclosure warning and exact `EXPORT PLAINTEXT`
in the form; a flag never substitutes for that human confirmation.

`--host-keys` contains independently verified bare OpenSSH public keys separated
by `|`. It is not discovery or trust-on-first-use. `--key-file` explicitly selects
key authentication and conflicts with `--auth password`. Blank credentials on
edit retain the existing matching credential kind, as in the menu. Proxy-password
retention likewise requires unchanged type/address/login. See [proxy limits](PROXY.md).

## Private-key files

A new key file may be an unencrypted or passphrase-protected OpenSSH/PEM key or a
ssjack key container, at most 1 MiB. When `auth` is `key` and the credential field
names a file, the form offers an optional hidden `Key passphrase` field. The file
is imported in memory and stored only inside the encrypted database; no plaintext
file is written. A missing passphrase, a wrong passphrase (or damaged file), an
unsupported format and an unreadable file are refused with distinct fixed
messages. After importing an unencrypted source, ssjack warns that the source file
remains on disk unchanged. The refusal reason and the warning come from the bytes that
were actually imported; the file is not read a second time. A helper attached to a
keeper of an earlier build cannot get them, so that keeper refuses a key-file import
and nothing changes: restart the keeper with the same build.

Changing `Authentication`, the MCP authentication, or the proxy type, address or
login wipes the hidden value already entered for it. Changing the key file wipes
the entered key passphrase. Enter those values again.

## Secret warnings

The form warns, without blocking Apply, when an SSH, proxy or MCP password or an
application value is short or easily guessed: output masking replaces the exact
stored value, so a correct guess printed by a remote command can be confirmed. The
export form also warns that an encrypted archive opens with the database password.

## Remote mcp-jack servers: `ssjack jack`

[mcp-jack](https://github.com/PHPCraftdream/mcp-jack) is a protocol around MCP: every request
is signed with the user's Ed25519 key, every answer with the server's, both sides can encrypt
them end to end, and the server decides who may call it. A short walk-through is in
[the README](../README.md#remote-mcp-servers-through-mcp-jack).

`ssjack jack COMMAND --server NAME --account NAME` keeps keys of remote mcp-jack servers in the encrypted database and manages users and invites on those servers. It asks for the database password and prints one line of public JSON. The model and the MCP bridge cannot use it: `jack.*` tools stay refused there. `ssjack help jack COMMAND` lists the options.

| Command | Effect |
| --- | --- |
| `enroll` | Create a key here and register it with an invite file |
| `import` | Store an existing key: raw 32-byte seed, private envelope or client credential; the server must accept it first (`--no-check` skips that) |
| `keygen` | Create a key and write its public file, for an administrator to register |
| `public`, `whoami`, `key-rotate` | Write the public file, ask the server who this key is, replace the key on both sides |
| `encryption` | Change the encryption mode of the stored key: `--mode off`, `optional` or `required` |
| `tools`, `call` | List the tools of the application behind the server, or call one: `--tool NAME`, arguments as a JSON object in `--args` or `--args-file` |
| `user-list`, `user-get`, `user-create`, `user-set-admin`, `user-revoke` | Users of the server (administrator key, remote administration enabled) |
| `invite-create`, `invite-list`, `invite-list-used`, `invite-revoke` | Invites; a code is written only to a new private file |

A key is stored with one of two routes. `--url` connects directly, to this computer or to another one: `http`, or `https` to a host whose certificate this computer trusts. `http` to another computer is always encrypted by mcp-jack, see [below](#encryption-of-mcp-jack). `--ssh-server`, `--ssh-account` and `--port` use an SSH account for agents as a tunnel to the server's loopback port. Requests and answers are signed in both cases, and the server key is pinned with `--server-public`. A credential file already contains the address, the audience and the server key. `--create` adds the remote MCP server and account entry and removes it again if no key was stored; its HTTPS endpoint is a placeholder that is never contacted. `--replace` changes the key or the route.

Public files and client credentials may be JSON, as the mcp-jack SDK writes them, or Ktav: both are read, and `--public-file` with a name ending in `.ktav` is written in Ktav.

An older ssjack cannot open a database that contains a direct connection, a remembered choice of a session without SSH, or an encryption mode other than `optional`.

### Encryption of mcp-jack

Calls and answers can be encrypted between ssjack and the mcp-jack server, inside HTTPS or the SSH tunnel or over plain `http`. Something in between, such as an HTTPS proxy in front of the server, then sees only key identifiers, sizes and times. Every key has its own mode; `--encryption` sets it when a key is stored and `ssjack jack encryption` changes it later.

| Mode | Server `off` | Server `optional` | Server `required` |
| --- | --- | --- | --- |
| `off` | plain | plain | refused by the server |
| `optional` | plain | encrypted | encrypted |
| `required` | refused by ssjack, nothing sent | encrypted | encrypted |

- The default is `required` for `http` to any address but a literal loopback one such as `127.0.0.1`, and `optional` everywhere else. ssjack refuses a weaker mode for such an address, so a remote server differs from a local one only by its address. No certificate is needed: both sides prove their Ed25519 keys, and the server key is pinned.
- `optional` continues without encryption only after a refusal signed by the pinned server, so nobody in between can switch it off. Use `required` when a plain request must never leave this computer.
- New session keys are made for every connection and at least once an hour. A signing key stolen later does not open recorded traffic.
- Enrollment is not encrypted. It contains the user name and the public key, never the invite code.
- Without HTTPS or SSH an observer of the network still sees addresses, key identifiers, sizes and times, and the name in an enrollment. The combination of standard algorithms is mcp-jack's own and has not had an independent review.

No SSH account is needed for direct connections. `ssjack vault init --no-ssh` creates a database without one, and `ssjack run HARNESS` then offers only the remote MCP connections. When the database also has SSH accounts, `ssjack --no-ssh run HARNESS` starts the same kind of session: it gives the harness no SSH command, transfer or registered application.

```console
ssjack vault init --no-ssh
ssjack jack import --server pc --account agent --create --key-file agent.credential
# a server on this computer, then one on another computer (encrypted by itself)
ssjack jack enroll --server pc --account root --create --invite-file invite --admin true --url http://127.0.0.1:3000/mcp --audience process-jack --server-public server.public.json
ssjack jack enroll --server nas --account root --create --invite-file nas.invite --admin true --url http://192.0.2.10:3000/mcp --audience process-jack --server-public nas.public.json
ssjack jack invite-create --server pc --account root --invite-file new.invite --admin false
```

When the server listens on the loopback address of another machine, use an SSH account of that machine as the tunnel. The account needs only port forwarding; the harness gets no shell unless you start the session with that account.

```console
ssjack -p box add
ssjack jack import --server pc --account agent --create --key-file agent.credential --ssh-server box --ssh-account main
ssjack --no-ssh run claude
```

`call` works without a harness, for scripts and checks. It uses the same key and route as a session, runs the tool once and prints its result unmasked; `jack.*` tools are refused. Every call unlocks the database again, which takes a few seconds.

```console
ssjack jack tools --server pc --account agent
ssjack jack call --server pc --account agent --tool pj_status
ssjack jack call --server pc --account agent --tool pj_process_logs --args '{"name":"web","tail":20}'
ssjack jack call --server pc --account agent --tool pj_process_restart --args '{"name":"web"}'
ssjack jack call --server pc --account agent --tool pj_process_add --args-file worker.json
```

The last one needs `access: configure` on Process Jack; `worker.json` is
`{"name":"worker","config":{"command":"./worker.sh"}}`. Windows PowerShell 5.1 drops the
quotes inside `--args`, so use `--args-file` there.

An answer that does not arrive is reported as unknown and nothing is repeated. `key-rotate` then asks the server with both keys and keeps the one it knows. The key file given to `import` is unencrypted and is not deleted.

## All credentials: `ssjack cred`

`ssjack cred` does the same work from scripts and the plain console; no menu opens. It works next to a running session.

| Command | Does |
| --- | --- |
| `cred list` | Shows all credentials without their values |
| `cred set ssh\|secret\|mcp` | Asks for a password, a token or a secret value at a hidden prompt |
| `cred import ssh\|jack\|secret\|mcp` | Reads the credential from a file |
| `cred export ssh\|jack\|secret\|mcp` | Writes one credential to a new private file |
| `cred delete ssh\|jack\|secret\|mcp` | Deletes one credential after `DELETE` is typed, or with `--yes` |

```bash
ssjack cred set secret --name DB_PASSWORD
ssjack cred import secret --name DB_PASSWORD --server box --file password.txt
ssjack cred import ssh --server box --account deploy --login deploy --address box.example:22 --host-key-file box.pub --key-file id_ed25519
ssjack cred import jack --server pc --account agent --key-file agent.credential
ssjack cred export ssh --server box --account deploy --to deploy.key
ssjack cred delete secret --name DB_PASSWORD
```

- `set` and `import` add a new credential; `--replace` changes an existing one. A value is never an option, because other programs can read the command line.
- `export` encrypts an SSH key with a new passphrase. Every other file is unencrypted and needs `--plaintext`. For an encrypted copy of many credentials use `ssjack owner export`.
- `delete` changes only the database. The remote server still accepts the key until you revoke it there. The last SSH account takes its server entry with it. An SSH account that serves an mcp-jack key as its tunnel, and a server with secrets of its own, cannot be deleted before those.
- A new mcp-jack key is made with `ssjack jack enroll` or `ssjack jack keygen`.

The owner menu has the same actions: `import-secret`, `export-secret`, `export-ssh`, `remove-account`, `remove-server`, `import-jack-key`, `export-jack-key`, `edit-jack-encryption` and `export-mcp-credential`. Its single exports are always unencrypted and need `EXPORT PLAINTEXT` typed in the form.

## Secrets and placeholders

A secret is a key and a value in the encrypted database, next to the SSH and mcp-jack keys. The key is also the placeholder: the model writes `{{KEY}}`, ssjack puts the value there just before sending, and masks the exact value in what comes back.

| Where `{{KEY}}` works | Which secrets |
| --- | --- |
| The command of `remote_exec` | Global secrets, and those of the SSH server the command runs on. The server's own secret wins over a global one with the same key |
| Text arguments of a tool of a signed mcp-jack server | Global secrets |
| The arguments of your own `ssjack jack call` | Global secrets |

- Nothing is inserted anywhere else: not in transferred files, application commands, human SSH sessions or calls to a remote MCP server without mcp-jack.
- An unknown `{{WORD}}` stays as it is, because it may be a template of another program. Spaces inside the braces are not accepted.
- An agent session uses only the secrets you [marked at its start](SESSION-CHOICE.md).
- The model sees the keys through the tool `secret_keys`, never the values.
- Masking covers more than the marked secrets: every stored value of the database, also one that was replaced during the session, becomes `[REDACTED]` in the output of SSH commands, applications and MCP tools. Each stream is masked on its own; your own SSH sessions are not masked. `ssjack --no-output-filter run HARNESS` turns this off for one launch: the output of an SSH command then shows even a value that was inserted into it. A value inserted into an mcp-jack call stays masked in its answer.
- A value is text of 4 bytes to 16 KiB. All records of one database together have at most 64 KiB.

What this does not protect against: a model that may run commands can make a command transform a value, for example encode or split it, and masking finds only the exact value. Mark only the secrets that a session needs, and bind a secret to its server where possible. In an SSH command the value is part of the remote command line, which other users of that machine may see while it runs; `printf %s '{{KEY}}' | command` keeps it out of the command's own arguments. A server that receives a value can store it: Process Jack, for example, writes it into its configuration file.

A database of an earlier version may hold a secret without a value: the value was in the separate application store, which was removed. Such a secret is listed but not inserted. Set it again or delete it.

## Import by the model

`ssjack --allow-credential-import run HARNESS` lets the model add credentials to the database during that session. Without the option the tools are neither offered nor accepted.

| MCP tool | Adds | Source |
| --- | --- | --- |
| `credential_import_jack` | A key of a remote mcp-jack server | Client credential, private envelope or raw seed file; a direct connection is checked with the server first |
| `credential_import_ssh` | An SSH account, and its server when it is new | Private key file (with an optional passphrase file) or password file; a new server also needs its address and public host key |
| `credential_import_secret` | A global secret or a secret of one server | Text file of 4 bytes to 16 KiB |

- The model passes a file name. The keeper reads the file, and the answer contains only names, key ids and public fingerprints.
- An import only adds. Stored entries are never replaced, removed or shown, and SSH accounts are always stored for agents only.
- The importing session can use a new secret at once; later ones only if you mark it. A new key or SSH account has no effect on the running session: you choose it when you start the next one. The model picked its address and host key, so compare them with a trusted source first.
- A key for a server behind an SSH tunnel is stored without a check: the model must not use an SSH account that you did not give to the session.
- The source file stays where it is. A harness that can read files can read it too; delete it after the import.

The option also starts a session in a database that has no connection yet, so the first credential can come from the model.

## MCP-JACK binding enrollment

Binding enrollment runs only from the trusted owner terminal. Select a remote MCP account, an agent-eligible SSH route, audience and gateway port, then manually pin the server's Ed25519 public key. The hidden invite is used for one enrollment attempt; the owner generates a fresh signing seed locally and verifies the returned KID, name and asserted admin status before binding data can be saved. Confirm the displayed account, audience, server-key fingerprint and trust warning before continuing. If saving fails, press R to retry the save only: it reuses the RAM-only binding, first reads the current binding back to learn whether the earlier attempt was applied, and never reruns enrollment or repeats an applied change. While a verified enrollment is unsaved, only R (retry save) and A (abandon) are accepted; abandoning, cancelling or exiting clears the secrets and reports the KID. The gateway administrator may need to remove an orphan key. Uncertain outcomes are not retried automatically. The invite code is never sent: the request carries a proof that works only for this new key, audience, name and time. After an uncertain outcome ask the gateway administrator to remove the reported KID if it was registered and to revoke the invite if it is still unused. Replacement and removal capture the binding token shown when their trusted-terminal confirmation opens, require typing REPLACE or REMOVE respectively, and refuse if the binding changed since the token was captured. These actions share the owner-menu lifecycle and are available through both menu and command; a command never supplies confirmation or binding data. Success requires a flush and a confirmed saved revision.

| Action | Selection | Optional metadata parameters |
| --- | --- | --- |
| `add-jack-binding` | `--server NAME --account NAME` (remote MCP server/account) | `--ssh-server NAME`, `--ssh-account NAME` prefill the matching SSH route fields as read-only metadata; `--encryption` |
| `replace-jack-binding` | `--server NAME --account NAME` (remote MCP server/account) | `--ssh-server NAME`, `--ssh-account NAME` prefill the replacement SSH route fields as read-only metadata; `--encryption` |
| `remove-jack-binding` | `--server NAME --account NAME` (remote MCP server/account) | None |

The `add-jack-binding`, `replace-jack-binding` and `remove-jack-binding` commands accept the remote MCP server/account selectors; add and replace additionally accept optional SSH route selectors and the encryption mode. Invite, server-key pin, audience, gateway port, expected-admin choice and every confirmation are terminal-only, never argv/options/prefills. Replace/remove capture the current opaque binding token for confirmation; if the binding changed before Apply, the operation is refused as stale rather than applying against the newer binding. The token is metadata for stale-change detection, not a CLI input.

## Keeper-backed owner key rotation

`owner rotate-key` is a dedicated trusted-terminal route, not a menu form, and
remains outside menu parity. Rotation supports direct SSH public-key accounts;
password and proxied accounts are refused. Exact server/account selectors are
required. Repeated inherited root `--server`/`--account` selectors remain last-wins; repeated
action-local selectors after `ACTION` are rejected. The CLI requires a fresh
hidden owner-database password; startup argv/environment password sources are
refused. It displays metadata-safe identity and endpoint, selected profile/usage,
saved host-key fingerprints, old/new client-key fingerprints, saved revision,
PlanID and opaque operation ID. Before a remote add, the owner must enter the
exact ROTATE confirmation bound to the displayed identity, revision and operation.
Preparation and each phase transition are persisted before possible remote
effects. New-key login is verified through stored host pins before the
selected-account encrypted commit; completion does not prove every agent adopted
the key, and active sessions/jobs are not restarted or killed.

An unknown add outcome requires a separate `--recover` invocation with exact
VERIFY-ONLY confirmation. It verifies with the pending key and commits if
successful; it never replays an uncertain add. The packet `recover` action only
inspects/claims state. A prepared no-effect orphan may be cancelled by one
separate `--recover --cancel-prepared` invocation after its exact
CANCEL-PREPARED confirmation; no earlier claim command is required.

A journal stuck after an attempted add (attempting, unknown or added) that can
never be verified can be closed by one separate `--recover --abandon`
invocation. It displays the old and new client-key fingerprints and requires the
exact ABANDON confirmation. Abandon is local: no remote call is made, the unused
new private key is destroyed, and the current key stays in use. The journal ends
in the cancelled phase. The remote add is not undone, so the new public key may
remain in `authorized_keys` until you remove it through a trusted session.

After a rotation completes, and before archiving it, a separate
`--retire-old` invocation can remove the old remote key. It displays the old and
new client-key fingerprints and requires the exact RETIRE-OLD-KEY confirmation.
The keeper authenticates with the new key and removes only the bare old public
key entry from the selected account's regular `authorized_keys`. It refuses
option-bearing entries, symlinks and a missing new key, keeps the previous file
as `authorized_keys.ssjack-retired`, and is safe to repeat. Every other client
that still uses the old key loses access, so verify them first. The command
refuses while another saved profile of the same remote account still holds the
old key. Archiving
discards the old public key from the journal, so retire before you archive.

A completed journal blocks another rotation until the owner explicitly archives
it. For the exact selected server/account, run a separate command:

```sh
ssjack --vault DATABASE owner rotate-key --server production --account deploy --archive-completed
```

The CLI displays the retained completed identity/revision and requires the exact
ARCHIVE confirmation bound to the selected identity, revision and operation ID.
The archive path is generated randomly and committed with
no-overwrite semantics. The operation copies the exact current encrypted database
ciphertext to that durable recovery file, verifies it and retains an archived
tombstone receipt with recovery path and ciphertext SHA-256. The preserved
snapshot contains the old and replacement private-key recovery material inside
the unchanged database encryption profile; no plaintext export or new KDF is
used. Archive does not retire remote authorization, and there is no automatic
archive or retirement. Run a later `rotate-key` command in another invocation
to prepare the next plan.

Archived recovery path/digest and completion evidence are metadata, not
authority. The tombstone preserves the original operation ID and PlanID; PlanID
advances monotonically only when a later, separate prepare succeeds. Archived-only
private material is outside the live database and is not automatically unlocked
for the model-output guard merely by masking. In the running keeper, the default
credential guard covers current credentials and pending/recovery new-key
material plus the retained old key while that journal remains live, within
collector bounds; guard history covers previously admitted values in RAM
and is lost on restart. Human terminal sessions stay unfiltered, and the mandatory
token callback remains unchanged. Exact-source public CI acceptance for this
route is pending; no pass is claimed.

## Ordinary SSH job credential refresh

During a keeper's ordinary full-mode version-2 session, an owner can persist a
credential-only replacement for the selected non-proxied agent account using the
existing trusted `edit-account` form/command. This covers key-to-key and
password-to-password changes only. Install the replacement on the server through
an independently trusted procedure first. The owner edit changes the local saved
credential; it does not contact or remotely verify the server. A later admitted job
uses the selected identity, and its SSH handshake verifies authentication for that
connection only; that does not establish who issued or installed the credential,
install it, or revoke any identity. ssjack does not automatically revoke the previous
identity.

Each new ordinary SSH job synchronously captures its SSH configuration and
matching output guard against one saved session revision and ciphertext digest.
The admitted job and its existing SSH connections keep that capture; only later
jobs use a persisted replacement. Human SSH connections, startup stream captures,
application grants and proxied or version-1 startup paths retain their existing
frozen behavior. Scope changes to server/account identity, account name, endpoint,
login, authentication type, effective usage, host pins or SSH policy make new live
admission unavailable instead of falling back to startup credentials. A display-only
server rename does not change this scope.

This is not generic reconciliation or a guarantee that all consumers adopted an
edit. Live status is process/session metadata, not a durable credential-revision
journal; restart loses delivery/adoption evidence. See
[owner IPC limitations](OWNER-IPC-PROTOCOL.md#ordinary-full-mode-ssh-job-refresh).
Acceptance requires exact-source public CI for the ordinary SSH live lifecycle;
this does not establish coordinated server-side key installation or revocation.

## Remote MCP management

MCP actions use the same owner form and persistence path. Their `--server` and
`--account` selectors name remote MCP records, **not SSH records**. Merely opening
these pages or commands does not connect to the endpoint.

| Action | Selection | Optional metadata parameters |
| --- | --- | --- |
| `add-mcp-server` | New MCP server | `--name`, `--url` (HTTPS only) |
| `edit-mcp-server` | `--server NAME` | `--name`, `--url`, `--enabled true\|false` |
| `remove-mcp-server` | `--server NAME` | Exact `REMOVE` in the form; also removes its accounts |
| `add-mcp-account` | `--server NAME` | `--account`, `--auth none\|bearer\|basic`, `--login`, `--enabled`, `--credential-action` |
| `edit-mcp-account` | `--server NAME --account NAME` | `--auth`, `--login`, `--enabled`, `--credential-action` |
| `rename-mcp-account` | `--server NAME --account NAME` | `--name` |
| `remove-mcp-account` | `--server NAME --account NAME` | Exact `REMOVE` in the form |
| `edit-mcp-header` | `--server NAME --account NAME` | `--header`, `--header-action replace\|clear` |

Primary `--credential-action` accepts `keep`, `replace` or `clear`. `keep` requires
an existing account with unchanged authentication kind and username. `replace`
requires a hidden token/password. `clear` requires `--auth none`, an empty username
and an empty credential field. New public accounts default to `none`/`clear`.
Hidden input never appears in argv, display metadata or help output. Header edits
replace or clear one canonical custom credential header; at most four are allowed.
Reserved Authorization, routing, framing and MCP headers cannot be overridden.

Display-only renames preserve remembered choices. Endpoint/policy/credential edits
invalidate prior preselection; active sessions do not silently adopt edits. The
launch checkbox selector and the supervised remote MCP bridge are implemented;
native bridge acceptance remains task #318. Selected MCP archive export/import is
integrated with the existing owner archive path; see the archive format and shared
owner form documentation for selection, compatibility and import behavior. Existing
MCP records are opt-in for export and are not included by default.

```sh
ssjack owner add-mcp-server --name docs --url https://docs.example/mcp
ssjack owner add-mcp-account --server docs --account work --auth bearer --credential-action replace
ssjack owner edit-mcp-header --server docs --account work --header X-Api-Key --header-action replace
ssjack owner rename-mcp-account --server docs --account work --name personal
```

## Examples

```sh
ssjack owner add-server --name production --address host.example:22 --account operator --login deploy --auth password --usage human
ssjack owner edit-account --server production --account operator --key-file ./approved-key.pem
ssjack owner edit-proxy --server production --type socks5 --address proxy.example:1080 --login operator
ssjack owner add-secret --scope global --name api-token
ssjack owner edit-secret --scope server --server production --secret api-token
ssjack owner export --scope account --server production --account operator --destination owner.zip
ssjack owner export --scope mcp --mcp-accounts 00112233445566778899aabbccddeeff --destination mcp.zip
ssjack owner import --file owner.zip
ssjack owner pending --action retry-db
ssjack help owner edit-account
```

For the first example, the form asks for the SSH password and verified host keys
not supplied by parameters. Supplying all metadata never supplies a password or
removes Apply. Everything works on Windows, Linux and
macOS.

## Import and recovery

Import still authenticates the archive in RAM, shows metadata/conflicts and
requires exact `IMPORT`. It never silently merges or overwrites. The command
waits for complete application. An import is one change of the database: all of it
or nothing. The import plan lives
only in the coordinator's RAM and is lost when that coordinator exits. An attached
helper owns its inspected plan; another helper cannot act merely by knowing its
PlanID. Disconnect cleans up no-effect state only. A plan whose save failed
requires an explicit recovery decision against freshly displayed revision/PlanID;
attachment never resumes it automatically. Use a retained keeper or `--interactive`
session when in-process recovery matters. Abort does not roll back entries already
applied.

SSH connection is already available through `--server NAME --account NAME ssh`;
commands do not connect just because metadata was displayed or a form was opened.
Root provisioning/grants, harness/internal endpoints and standalone key-container
operations retain their separate interfaces and authority. They are not silently
added to this database-owner menu.

## Parity acceptance

Registry/navigation tests enumerate the actual owner-menu management forms and
require a command for each, then require a shared form for every registered owner
command. Effect tests drive the menu and parameterized path and compare changes,
export scope and recovery dispatch. Bubble Tea Program tests exercise secret
masking in raw renderer output, immutable metadata, cancellation, persistence
failure and import confirmation. Production CI additionally drives the real CLI
in tmux against a synthetic full-profile database, checks cancellation preserves
ciphertext and reopens the result to verify metadata and hidden credentials.
These tests are acceptance checks, not a claim that an unrun candidate passed.
