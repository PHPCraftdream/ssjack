# Named server directory

This work extends the encrypted credential database. It does not introduce
additional database owners, an enrollment service, restricted-runner expansion,
SSH server hardening, synchronization, or native/OpenClaw adoption.

## Ownership and SSH accounts

The person unlocking the database is its administrator. Multiple users of one
SSH server are modeled as multiple named accounts inside one named server, not
multiple owners of the database. Each account selects exactly one username and
one private key or password. Selecting an account is not permission to connect,
read files, or deliver secrets.

Payload version 1 contains the existing named `targets` credential records.
Payload version 2 retains those records and adds closed `servers` and `secrets`
directories. This payload version is independent of the encrypted container
format. Container encryption and production key derivation remain unchanged.

- Servers have stable random IDs, unique names, and named accounts referring to
  credential record IDs. Every credential belongs to exactly one account.
- Accounts of a server share its endpoint, verified host-key set and optional
  [SSH proxy route](PROXY.md). Proxy credentials are encrypted with the selected
  account records, inherited by new accounts and never returned in metadata. Different
  logins can have different credentials, usage restrictions, and SSH policies.
- Names use the existing case-sensitive 1–64 character ASCII name rules.
- Renaming a server does not change its ID or the scope of its secrets.
- The existing 64 KiB credential payload bound remains enforced. Large-file
  streaming is a separate data path, not an unbounded credential database.

## Secrets

A secret has a stable ID, a name, a scope and a value, all inside this database.
An empty server ID means global scope; a nonempty ID selects one existing server.
Names are unique inside a scope. In an SSH command on a server, the server's own
secret wins over a global one with the same name. How an agent uses them is
described in [Secrets and placeholders](OWNER-CLI.md#secrets-and-placeholders).

Databases of earlier versions may hold references to values in a separate
application store. That store was removed. Such a secret is listed without a
value: set it again or delete it. The saved link to the store is dropped with the
next change of the database.

## Creation and compatibility

`vault init` creates payload schema v2 directly. The initial server and credential
profile keep the selected profile name (`main` by default); its account is named
`main`. Existing directory databases need no conversion. The pre-release legacy
profile converter has been removed. Legacy payload readers remain for separate
profile operations, but cannot supply directory semantics or enter the owner menu.
Startup, updates and installation never rewrite a payload automatically.

The encrypted container format is independent. Its explicit `vault upgrade`
operation, backup/recovery rules and cryptographic profile are unchanged.

## Owner-controlled export

The owner menu exports all or selected server/account/global scopes, including
the selected values. ZIP export
is encrypted by default; deliberate plaintext requires exact `EXPORT PLAINTEXT`.
Output publication is exclusive and protected (Unix permissions or Windows owner
DACL). Plaintext is an authorized final
artifact, not permission for incidental staging, MCP disclosure or logs.

Import reads these encrypted/plaintext archives in RAM, shows metadata and
conflicts, then requires exact `IMPORT`. It preserves credential bytes/settings
and scopes and refuses collisions without merge or overwrite. An import is one
change: all of it or nothing. See [menu](OWNER-MENU.md) and
[archive](OWNER-EXPORT-FORMAT.md).

## In-memory editing and background persistence

The session backend unlocks the database once and retains its master only for
that session. Apply validates an owned candidate before changing the in-memory
state. Invalid or cancelled forms never queue a save. One background worker
seals snapshots using the retained master, fresh nonces and the unchanged data
encryption layers. At most one save is active and one latest snapshot is queued;
obsolete queued snapshots are cleared rather than allowed to overwrite newer
state. Plaintext snapshots remain in RAM and are cleared after use.

A trusted owner coordinator may hand an already authenticated, unchanged Vault
to StartSession rather than derive the database key a second time. The handoff
checks both a private in-memory canonical-payload fingerprint and the encrypted
file revision; it refuses edits or another writer's replacement before transfer.
The private plaintext fingerprint is never serialized or returned. A saved
ciphertext digest can identify a fully persisted file for a later durability
check; that digest is metadata, not permission or a master-key getter.

Status distinguishes the current revision, the last saved revision, pending
work, and a save error. Persistence errors pause automatic saves without erasing
the latest in-memory state. Retry is explicit and never bypasses revision checks
against another writer's changes. Close waits for the current revision, joins
the worker and clears session state/key. A failed or cancelled close keeps the
session available; abandoning unsaved state requires explicit owner-confirmed
Discard. No decrypted snapshot is written to a temporary file.

The Bubble Tea terminal starts only with `--interactive`, optionally focused by
`--server NAME --account NAME`. Missing arguments and TTY detection never open
its menus. It lists human-permitted connection points before management actions;
even a single point requires explicit Enter. Named CLI commands refuse ambiguous
accounts; explicit legacy profile selection remains compatible. Manual password
input and key-file selection are available, not multiline private-key paste.
SSH handoff reuses the unlocked session; inability to release input fails closed
instead of starting a competing reader. Windows VT consoles may require restart.

## Password authentication

Password authentication selects exactly one owned credential. Each SSH dial
records fresh evidence that the SSH library actually offered that password;
a successful connection without authentication is not proof of the selected
account. Host-key verification happens before password authentication. Arbitrary
untracked authentication methods and fallback mixtures remain refused.

SSH library authentication objects own their credential independently of vault
buffer cleanup. As with parsed private-key objects, Go/library memory cannot be
promised to be perfectly wiped; no disk, log, argv or environment copy is added.
Key-rotation commands reject password-only accounts before contacting a server.
