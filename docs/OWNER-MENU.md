# Explicit owner terminal editor and connection picker

Start the Bubble Tea picker with `ssjack --interactive --vault DATABASE`.
Use `ssjack --interactive --server production --account deploy --vault DATABASE`
to open a particular account directly. With only `--server`, the server page
lists its accounts for explicit navigation. Unknown selectors refuse, and legacy
`--profile`/`-p` cannot be combined with named server selectors.
No command, omitted selectors, and terminal detection never enable the editor implicitly.
Interactive mode requires terminal input and output and refuses command/mode
combinations before requesting the database password. Named selector syntax and
conflicts are also checked before unlock; actual directory names are resolved only
after authentication. Directory payload schema v2 is required; `vault init`
creates it directly. Legacy profile databases are not converted by this editor.

For a single parameterized action, use [`ssjack owner ACTION`](OWNER-CLI.md).
It opens these same forms with supplied metadata read-only, prompts for secrets
and exits after persistence instead of returning to the picker.

The database password is requested once. The existing owner coordinator retains
its authenticated session in RAM and serializes encrypted persistence. The root
screen is a connection picker: first one entry per named SSH account whose usage
permits human use (`both` or `human`), labelled with the escaped server name,
address, login, account name and authentication kind; agent-only accounts are not
listed. With no such account (including an empty database) a non-actionable
`(no SSH connections available)` entry is shown and only reports a message. The
management items follow unchanged: servers, global secrets, remote MCP servers, export,
import, pending change, application approvals and exit. The management screens cover their named SSH accounts,
server-scoped secrets and explicit pending-operation controls. Names and public metadata
are visible; passwords, private-key paths entered as credentials and secret
values are masked. Terminal-control characters in metadata
are quoted. Raw backend error strings are not rendered.

## Server proxy settings

Servers → SERVER → **[Edit SSH proxy]** selects `direct`, `socks5` or `http`
(HTTP CONNECT), proxy `host:port`, optional login and masked password. It applies
to every account; new accounts inherit it. Cancel clears input without mutation.
Blank password preserves only an unchanged type/address/login; endpoint changes
require re-entry. `direct` removes the saved route and credentials. No environment
proxy, redirect or direct fallback is used. Proxy-hop authentication is unencrypted;
SSH inside the tunnel still requires verified destination pins and the selected
SSH credential. See [proxy guide](PROXY.md) for bounds, grants and session lifetime.

## Human SSH connection

A connection starts only when the owner presses Enter on a connection entry, or on
the `Connect via SSH` item at the top of an account screen (shown only when that
account permits human use). Other keys, a single available entry, and
`--server`/`--account` startup selection never connect; the selectors only focus
the server or account screen. Selection ends the Bubble Tea program without
closing the database session. The command then asks the already unlocked session
for a client configuration for that one server/account (`HumanSSH`; a second
unlock is never requested and no credential bytes are returned). The session
refuses closed state, unknown server or account, and accounts that do not permit
human usage. The configuration uses only the verified host-key pins stored in the
encrypted database, built from a copy of the credential, so later edits or close
cannot alter it. The shared terminal handoff (size query, `TERM`, resize
watcher, raw mode, built-in SSH client, no external `ssh`) then runs on the real
terminal, which the exited program has restored and no longer uses. The same model
resumes in a fresh program on the root screen position it had; its metadata is
refreshed and a fixed message reports `SSH session ended (exit code N)` or a
generic failure that made no database change. Raw error text is never displayed.
Terminal input is owned by an explicit pump that starts only after the SSH shell
is established and is cancelled and joined when the session ends; the whole
cancel and join is bounded by one 2 second timer, and a cancel call that blocks
counts as not released. On Linux, macOS and BSD the cancellable reader cancels
the blocked read via epoll or select, allowing the picker to resume. Input already
read for a closing SSH session is not replayed into the picker. On
Windows consoles in VT-input mode the library cannot cancel the read, so a
connection there normally ends in the fail-closed exit rather than a resumed
picker; resuming is not claimed to work on Windows. On failure to release, the
reader's handles are not closed (a read or cancel may still use them), the
terminal mode captured before the reader was created is restored, the picker
does not resume, and the command exits through the bounded database close and
reports that terminal input could not be released. If the owner cancels the whole
command meanwhile, the final bounded close below still runs.

Use arrows to navigate, Enter to select, Tab/Shift+Tab to focus fields or buttons,
and Escape to cancel or go back. Apply transfers owned input to a Bubble Tea
command; Cancel clears it without calling the backend. For a secret field, the first
Enter opens the hidden prompt; Enter again submits the entered value, including a
blank value. Esc or Ctrl+C cancels without changing the stored value. Tab, Esc,
an arrow or another control key in the middle of the value discards it and asks for
Enter; everything typed before that Enter is discarded, so the rest of the value
cannot reach the shell. Ctrl+C ends the prompt at once. The prompt
uses a raw terminal reader because Ultraviolet hands out a slice into an internal
reused buffer; a later batch may overwrite unread bytes (upstream #241). If a
bounded input drain cannot complete, the model requests quit; this does not guarantee
that all queued tail bytes are discarded. Focused secret-field Bubble Tea key and
paste events are ignored, so those events cannot populate or alter the field.
Editing an account with a blank
credential keeps its current credential only when the selected authentication
kind matches. New key authentication imports a bounded existing private-key file;
it does not create plaintext staging. An encrypted file needs its passphrase in the
hidden `Key passphrase` field, shown once a key file is entered; see
[private-key files](OWNER-CLI.md#private-key-files). Weak passwords and values
draw a non-blocking warning. Server creation requires independently
verified bare OpenSSH host keys separated by `|`. No scan or SSH connection is
performed by these forms. Server connection edits update every account together;
blank replacement host keys retain the verified pins, and public fingerprints
are displayed in the server view. Duplicate account creation refuses rather than replacing
an existing account. Existing account names are not renamed through this form.

Secret scope is selected through the tree, not inferred through fallback. Removal
requires the explicit `REMOVE` confirmation. A value is saved in this database
together with its name. `Pending change` accepts `retry-db`, `resume-import` and
`abort-import`; opening the editor never automatically replays an interrupted operation.

Persistence status distinguishes saving, saved, errors, and pending owner decisions.
Exit waits for the coordinator; a failed close leaves the picker running. Terminal
failure, external cancellation or a connection-free exit attempts a bounded final
close (one minute) and returns an
error if unresolved state remains. This is not a process-crash durability guarantee
for unsaved input. There is no implicit discard action. The owner leaves through
the Exit item or Ctrl+C; ending an SSH session returns to the picker.

## Owner import

The root item `Import credentials and values` (after Export) imports an owner
export archive into the open database. Nothing is applied until an explicit
confirmation.

1. The form has `Archive file` and `Archive password`. The password is masked and
   may differ from the database password: it is the password the archive was
   exported with. Leave it empty for a plaintext archive. Apply waits for the
   inspection (an encrypted archive costs one unlock (four sequential Argon2id derivations)); the archive file is only
   read and the database is not touched.
2. A wrong password, modified or invalid archive shows a fixed message (`wrong
   archive password or modified archive`, or `not a valid ssjack owner export`)
   and nothing is staged. Raw errors are never shown.
3. A readable archive opens the preview screen. It shows only metadata: archive
   kind, counts, each SSH server with address and host-key fingerprints, each SSH
   account with login, authentication kind and usage, each secret with its name,
   scope (`global` or `server NAME`) and byte length, and MCP servers/accounts with
   endpoint, authentication kind and enabled state. Secret values, passwords,
   private keys, MCP tokens and custom-header values are never displayed.
4. If the plan conflicts with the destination, the preview lists every conflict, offers no confirm item and
   states that there is no overwrite and no merge. Otherwise `[Confirm import…]`
   opens a form that requires the exact text `IMPORT`; any other text refuses.
5. Confirming only queues the background apply and returns to the root screen,
   where a status line reports the progress, then
   `Import complete`.

Cancel semantics: Escape, Left, Ctrl+C or `[Cancel import]` on the preview
discards the staged material (the manager clears it); Escape on a form cancels it
without calling the backend. Staged material exists only in RAM and is lost on
exit. A staged but unapplied plan is reported on the root screen (for example
after a confirmation that failed without effects). Choosing `Import credentials
and values` again then reopens the retained preview without a second read or
unlock and without the form; Escape there still discards the plan, as does
`Pending change` → `abort-import`.

While an import is inspecting or applying, choosing Import only shows `An import
is already running; wait for it to finish.` When one is incomplete it shows
`An import is incomplete: use Pending change → resume-import or abort-import.`
Neither opens a form. Idle and complete states open the form as usual.

The plan is refused as a whole: an existing server, account or secret with the
same ID or name, a limit of the database, or a value that a secret cannot hold.
While an import is applying, no other edit is accepted.

An import is one change of the database: all servers, accounts and secrets of the
archive, or none. If saving that change fails, the status line reads `Import
INCOMPLETE`: use `Pending change` → `resume-import` to save it again, or
`abort-import` to drop the plan; abort keeps what is already in the database. The
plan exists only in this process's memory and is lost when ssjack exits.

## Current boundaries

The Export menu captures a visible server/account/global scope and defaults to
encrypted output. It can also explicitly add MCP accounts from the revision-bound
metadata snapshot; the form lists stable IDs, names, authentication types,
endpoints and enabled flags, and blank leaves MCP unselected. The MCP-only scope
requires an explicit account selection and does not add SSH accounts or values.
Plaintext requires a separate format choice and the exact `EXPORT PLAINTEXT`
confirmation after its disclosure warning. The form also warns that an encrypted
archive opens with the database password, so handing the archive to another person
means handing them that password. Output is exclusive; Cancel does not
queue export. See [owner export format](OWNER-EXPORT-FORMAT.md). Windows credential
export uses a protected owner-only ACL checked before writing.

This implementation does not yet include
multiline secret input or interactive
secret rename without a value replacement. The picker offers no connection
search or filtering and no agent connections. Existing command paths remain available
for their documented operations. Connected terminal/process-fault acceptance is a
separate gate; pure message tests do not establish it.

Bubble Tea is pinned to v2.0.10. Its dependency resolution and six-target linked
inventory were collected in public CI without raising existing module selections.
Exact license filenames/texts are retained in the release policy, including
`uniseg`'s `LICENSE.txt` and the Go `x/sync` patent grant. Factual source matching
is not legal approval.
