# Debug password option

**FOR DEBUGGING ONLY. This is dangerous.**

`--DANGER_ONLY_DEBUG_PASSWORD=VALUE` takes the real password of your database from
the command line, so ssjack can be run without a person at the terminal. Every
use prints a warning.

What you give up:

- Every program on the computer can read the password from the process list.
- That includes the harness and AI model started through ssjack: they can then
  open the whole database, with every key and password, which ssjack otherwise
  keeps away from them.
- It stays in shell history, process auditing, logs and chat transcripts.
- A script can answer confirmations that otherwise need a person.

After debugging with a real database, change its password with
`ssjack vault passwd`. Older copies of the database keep the old password; if it
may have leaked, replace the stored keys and passwords too.

## Use

The option must be the first argument, in the `=VALUE` form. A wrong password is
refused like any other.

```sh
ssjack --DANGER_ONLY_DEBUG_PASSWORD='your database password' list
```

What it changes:

- The value unlocks every database read and is used for every new secret that
  would be confirmed twice (database, container, key passphrase).
- When standard input is not a terminal, other questions (address, login, key
  file, confirmations) are answered by one line of standard input each.

It does not replace a real terminal for the full-screen forms (`--interactive`,
owner commands, remote MCP selection, key rotation, human SSH sessions).
