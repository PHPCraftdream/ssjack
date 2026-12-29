# What a session may use

`ssjack run HARNESS` asks for the database password and then shows one list of everything the harness could get: SSH accounts, mcp-jack connections, other remote MCP connections and secrets. The harness gets the marked entries and nothing else.

```text
Choose what this session may use
Space: choose   a: whole section   /: find   Enter: start   Esc: cancel

 SSH  (1 of 3)
> [x] box/deploy  deploy@box.example:22
  [ ] nas/backup  backup@nas.example:22
  [ ] web/deploy  deploy@web.example:22
 MCP-JACK  (1 of 2)
  [x] pc/agent  https://pc.example/mcp, encryption required
  [ ] pc2/agent  (new)  through SSH box/deploy, port 3000, encryption optional
 SECRETS  (1 of 40)
  [x] DB_PASSWORD  global
  [ ] DEPLOY_TOKEN  only for SSH box
```

| Key | Does |
| --- | --- |
| Up, Down, Tab, Page Up, Page Down, Home, End | Move |
| Space | Mark or unmark the entry |
| `a` | Mark all entries of the section, or unmark them |
| `/` | Show only entries that contain the typed text; Esc shows all again |
| Enter | Start with the marked entries |
| Esc, `q`, Ctrl+C | Cancel; nothing is saved and nothing starts |

## In the session

The tools of a marked mcp-jack or remote MCP connection appear in the harness under the name of
the server, such as `mcp__ssjack__process-jack_pj_status`; a server whose tools already start with
its name (`netivri_status`) does not get it twice. When that name is taken, the account is added
(`process-jack-agent_...`), and a server without a usable name gets `mcp<id>_...`. Characters other
than Latin letters, digits, `-` and `_` become `-`, and long names are cut to 15 characters. Each
description begins with the server and account it belongs to. So ask in plain words, such as
"show the status of the processes on pc". The
connection lasts until the session ends: a call that fails, takes too long (20 seconds) or is
canceled does not end it, nor does a restart of the server or a lost SSH tunnel. The answer then
says whether the call was sent; one that may have taken effect is never repeated by itself.

mcp-jack signs every call on its own, so the next one works at once. The connection to another
remote MCP server is opened again after a failed call, which takes a moment; a call made meanwhile
is not sent, and its answer says so. The list of tools is read when a connection is opened: when a
server gets new ones, detach and attach the connection, or start a new session.

A server that does not answer when the session starts, or no longer answers, is not given up: ssjack
asks it again, after 5 seconds and then less and less often, with pauses of up to a minute. Its tools
appear in the harness as soon as it answers. This takes none of the 16 places of the session.

## Change the connections without a restart

While a session runs, open another terminal:

```sh
ssjack session list                                       # every connection, on or off
ssjack session attach --server netivri --account agent    # its tools appear in the harness
ssjack session detach --server netivri --account agent    # they are gone again
```

Give `--vault FILE` when the session uses another database. The commands ask for the
database password, so only the owner can run them; the model cannot. `attach` also takes a
connection stored after the session began, for example right after `ssjack jack keygen` or
`import`. The server has to answer at that moment, otherwise nothing is attached. A change
lasts until the session ends; the next start shows the remembered choice. A session takes at
most 16 connections over its life. SSH accounts and secrets are still chosen at the start.

## The choice is remembered

- The database keeps one choice for all sessions. The next start shows it already marked and at the top of its section, so Enter is enough.
- An entry that did not exist the last time is not marked and says `(new)`.
- A changed connection has to be marked again: another address, user or host key of an SSH account, any change of a remote MCP connection. A new value or name of a secret changes nothing.
- The first start marks only the SSH account that was always used: `main`, or the only one.
- An older ssjack cannot open a database with a remembered choice.

## Details

- A session can use several SSH accounts. The harness sees them in `remote_targets` as `server/account`. Applications run on the first one: the account you name with `--server` and `--account`, else `main`, else the first by name.
- At most 16 remote MCP connections can be marked.
- A secret that is not marked is neither inserted nor listed by `secret_keys`. A secret of one server also needs an account of that server. A secret that the harness imports itself (`--allow-credential-import`) can be used at once.
- A tunnel account of an mcp-jack connection is used by ssjack only. The harness can run commands on it only if it is marked under SSH too.
- `--server NAME --account NAME` or `-p NAME` marks that SSH account instead of the remembered ones. `--no-ssh` hides the SSH section and keeps what is remembered about it.
- There is no list when there is nothing to decide: one SSH account and neither secrets nor remote MCP connections.
- Without a terminal the remembered choice is used; without one, only the usual SSH account and no secrets. A database with remote MCP connections needs a terminal.
- SSH accounts and secrets added in the owner menu during a session are for the next one.
