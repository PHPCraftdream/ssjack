# Remote MCP directory — implementation in progress

Encrypted records and shared owner CLI/TUI management are implemented. Full-mode
startup presents an explicit metadata selector after stable SSH profile selection.
After an explicit non-empty choice and receipt-checked preference persistence, it
hands the freshly prepared bounded launch, with its union guard, to the
supervised bridge runtime (`internal/mcpbridge`), which exposes the selected
remote MCPs only to this child harness invocation through the existing
per-launch stdio bridge. Empty choices persist without a launch or bridge.
Startup-selector, connected bridge and prepared-launch acceptance source is now
platform-neutral and wired into the native Linux, Windows and macOS CI matrix.
It covers twelve startup decisions/refusals and five connected scenarios against
a private local TLS fixture through the production-launched stdio bridge. This is
authored source, not actual three-OS runtime acceptance: exact-SHA public CI
receipts are pending owner CI. The accepted runtime at `6913e5f` and archive
receipts at `07290ca` are separate historical, verified CI receipts; neither
accepts this source revision. Task #318's complete native acceptance remains
pending, as does the dedicated #359 gate. The existing `ssjack mcp` command
retains its current session protocol.

## Encrypted records

The optional `remote_mcp` section lives inside the existing encrypted directory
payload. It contains stable-ID servers, server-scoped stable-ID auth accounts,
and the last explicitly confirmed selection for an SSH credential profile.
Profile identity, not OS username or SSH login text, separates selection contexts.
Renaming an SSH server does not change that context.

A server contains its display name, HTTPS endpoint, enabled state and a revision.
An account contains its server ID, display name, enabled state, revision, primary
HTTP authentication and optional credential headers. This first record layer
admits `none`, `bearer` and `basic` primary authentication. Up to four explicit
custom credential headers permit API keys and a Basic/Bearer-plus-API-key setup.
OAuth, mTLS, signing adapters and other transports are not implemented or accepted
by this schema. They must not appear as working authentication choices. A signed
mcp-jack identity is not an authentication mode of an account: it is a separate
private binding record kept beside the account (see
[the mcp-jack client design](MCP-JACK-CLIENT.md)).

Endpoints cannot contain URL userinfo, query parameters, fragments or control
characters. Credential headers cannot override Authorization, proxy credentials,
MCP protocol metadata, HTTP framing or routing headers. Header names are canonical
and credentials are bounded. Endpoint and account names are unique in their
respective scopes. Raw credentials are never included in display metadata.

The existing four sequential 1 GiB Argon2id derivations, 1000 actual data-encryption
layers and 64 KiB vault plaintext limit are unchanged. Record-count limits are
upper bounds, not a promise that every maximum-sized credential fits at once.
An oversized edit refuses before adopting the candidate or incrementing revision;
its owned credential buffers are cleared. Go zeroization remains best effort.

## Private owner mutation foundation

The shared directory dispatcher admits closed MCP server/account/header changes.
Primary credential decisions are explicit: `keep` requires the same authentication
kind and username, `replace` requires newly entered private bytes, and `clear`
requires `none` authentication with no username or supplied secret. New accounts
cannot request `keep`. Display-only account renames use a separate operation so
they do not invalidate remembered selections. Account policy or credential edits
increment the account revision even when the primary credential is kept.

Credential header edits explicitly replace or clear one canonical header; they
preserve unrelated headers and the primary credential. Server removal removes its
accounts and prunes remembered bindings. Account/server removal requires `REMOVE`.
These mutations are private owner operations, not model-accessible tools; the only
exception is adding credentials with `--allow-credential-import`, see
[owner commands](OWNER-CLI.md). They do
not perform network requests or change active sessions. The **Remote MCP servers**
owner-menu page and `owner *-mcp-*` commands use the same form descriptors and typed
dispatcher. Server/account names in these commands select the MCP directory, never
the SSH directory. Secret and confirmation fields have no argument options. See
[owner commands](OWNER-CLI.md) for selectors and examples.

The mcp-jack binding of an account is created, replaced and removed through its own
owner forms (`add-jack-binding`, `replace-jack-binding` and `remove-jack-binding`,
in the menu and in the `owner` command), because enrollment needs the one-time invite, a pinned server
key and an agent-eligible SSH route. Those forms are described in
[the mcp-jack client design](MCP-JACK-CLIENT.md) and [owner commands](OWNER-CLI.md).

## Remembered selection is not authorization

Each saved binding contains server/account IDs and the revisions the owner
confirmed. No token, live session capability or reusable permission is stored in
the selection. A fresh session still requires explicit owner confirmation.

- First use has no selected MCP, even when only one account exists.
- An explicitly confirmed empty list remains empty.
- One choice covers SSH accounts, remote MCP connections and secrets; see
  [SESSION-CHOICE.md](SESSION-CHOICE.md). A session without SSH must select at
  least one connection.
- Display-only renames retain stable identity and preselection.
- Changing an endpoint, enabled state or account credentials invalidates the old
  suggestion. It never silently changes a running session's endpoint or identity.
- Deleted accounts are removed from remembered lists; another account is never
  substituted. Disabling a server makes its accounts unavailable for preselection.
- The metadata-only `internal/sessionselect` list requires an explicit Enter,
  including singleton and empty choices. Cancel returns no choice and does not
  persist. `cmd/ssjack/internal/sessionchoice` keeps the exact bindings as owned
  metadata, never as a grant.
- The list is part of the full-mode startup; remembered entries are suggestions
  only. Selector cancellation and
  capture-refusal stop before persistence, launch issuance and child launch.
  After receipt-checked persistence, a refused launch preparation leaves the
  saved preference and receipt in place with no launch, child or network
  effect; uncertain outcomes are never automatically replayed. After
  confirmation, startup captures authenticated
  credentials before adoption and persists/flushes the preference against the
  original saved revision/ciphertext. A non-empty choice then issues a fresh
  bounded launch and installs its authentication-literal guard; an empty choice
  does not capture or issue a launch. The confirmed non-empty launch is consumed
  by the supervised bridge runtime: upstream sessions establish lazily when the
  harness bridge child first asks, so an untouched session performs no upstream
  network, and the model sees only the selected bindings' inventory under
  digest-based namespaces (`mcp` + hex(SHA-256 of the binding identity)[:6] +
  `_`, `internal/mcpbridge/internal/supervisor/bounds.go` `bindingNamespace`). The package-private
  `withMCPLaunch` method is a sequential one-shot access path; it is not
  exported and is never exposed at runtime, and does not promise concurrent-call
  safety.
- Model-facing credential, owner-store master, header, and grant getters, and
  model-facing grant issuance, are permanently prohibited, not pending work.
  Internal startup issuance of a private bounded launch does not expose a
  model-facing grant API.
- `RememberSessionAt` admission still checks the displayed revision, saved
  ciphertext digest, stable SSH profile and exact enabled bindings before queuing
  encrypted preference persistence. Busy/import/pending/recovery state and changed
  ciphertext refuse. Startup flushes and inspects the save receipt before issuing;
  uncertain outcomes are never automatically replayed.

Edits use the existing trusted owner session candidate/save path. Account input
buffers and metadata selections are copied, not retained from callers. Replacement,
removal, failed candidates and vault close clear owned credential byte buffers.

## Private upstream HTTP capability

`mcphttp.NewUpstream` now builds a lazy private HTTP capability from a fixed public
HTTPS endpoint and an enabled supported auth record. It does not establish owner
approval, mint a local session grant or start networking by itself. A one-shot SDK
transport uses explicit bounded HTTP exchange, no cookie jar, redirect refusal and
negative `MaxRetries`. It lives as long as the session;
listening-stream resumption refuses rather than silently reconnecting.

An upstream that carries credentials is refused with the fixed transport error
while `GODEBUG` contains `http2debug=1` or `http2debug=2`, because Go's HTTP/2
client would then log request headers, credentials included, to stderr. Go
matches these values anywhere in the variable, so a later `http2debug=0` does not
lift the refusal. The owner sees only the generic launch failure; unset the
setting and start again. HTTP/2 itself stays enabled.

Request/response/header/active/message limits and cancel/join ownership live in
`mcpflow`. Close only clears credential material after owned I/O joins; failed or
incomplete cleanup reports failure and retains it. Responses cannot expose injected
headers through `Response.Request`. SDK message bodies/errors remain private input;
the consuming bridge applies the parsed-result guard and fixed diagnostic
boundary (see below).
The startup known-literal output guard is not a parsed-result or diagnostic
boundary: `--no-output-filter` explicitly disables only that guard for a trusted
terminal, and human SSH sessions remain unfiltered. The prepared guard and launch
are consumed by the supervised bridge runtime.
Task #357's supervised bridge/harness runtime is implemented in this tree; #318
adds native acceptance source, not completed runtime acceptance. Runtime work at
`6913e5f` and archive receipts at `07290ca` are historical, verified CI
receipts for distinct earlier sources. This source revision has no exact-SHA
public CI receipts yet; owner CI is pending, and dedicated task #359 remains the
full gate. MCP archive selection and import remain on the existing owner archive
path and do not add sessions or grants.

## Private captured credentials and fresh launch capabilities

`Vault.RemoteMCPCapture` is the production authenticated entry for the startup
coordinator: while the loaded vault is still unadopted, it re-verifies the
canonical payload and the current on-disk ciphertext against the retained
authentication, requires the supplied digest to be that loaded cipher origin,
and privately captures the enabled confirmed records bound to the fresh
revision-zero session. A replaced or edited database refuses instead of
adopting foreign credentials, both before assembly and again at the return
boundary, where a mid-construction change revokes the newly owned copies. `Session.RemoteMCPCaptureAt` revalidates an
exact saved session state afterwards with the same evidence gates as
`OutputGuardAt`: closed or closing sessions, unsaved or failed persistence,
digest mismatch, unresolved owner intents, unknown SSH profiles and empty,
oversized, duplicate, unknown, disabled or revision-stale bindings all refuse
with a fixed sentinel. Neither seam returns credential values, performs a
network effect, a second unlock or a per-operation KDF.

`internal/mcpgrant` owns the captured bytes independently of caller buffers and
of Vault edits, adoption and close. Each capture carries a finite admission
lifetime bound to its construction context; cancellation and expiry are
rechecked at admission, at every record boundary and again before a launch is
returned, so a cancelled mint never returns a usable launch. Issued launches
carry both the capture's construction parent and the caller's issuance context
into their exchange lifetime, and the exact capture deadline instant refuses. One explicit
confirmed choice mints at most one bounded launch: at most 16 lazy upstream
capabilities, each a one-shot transport that lives as long as the session, plus
a union outputguard capability covering every transmitted authentication
literal, including Basic's encoded component. Stale, disabled, duplicate,
unknown and repeated issuance refuse. A failed or cancelled mint consumes the
capture because uncertain partial effects are never replayed; cleanup that
cannot join completely keeps the retained upstreams reachable through the
capture, whose close retries them instead of claiming joined completion, and a
failed construction clears its owned copies. Test source covers active-I/O cancellation and joined shutdown in the mcpflow
and mcphttp composition layers; this layer adds admission, one-shot, union-guard
and retained-cleanup ownership above that boundary.

The private capture, admission, one-shot, union-guard and retained-cleanup
ownership is covered by authored unit/composition test source; those tests were
not run here, and no CI result is claimed.

Task #318 now authors platform-neutral Linux, Windows and macOS native startup
and connected-bridge acceptance source, but does not establish actual three-OS
runtime acceptance. The exact-SHA public CI receipts remain pending owner CI;
`6913e5f` runtime acceptance and `07290ca` archive receipts are historical,
verified CI receipts for earlier sources, not this source revision. Existing
owner CLI/TUI management-effects and human SSH acceptance are unchanged. The
separate #359 full gate remains pending.

## Supervised remote MCP bridge runtime

The bridge runtime lives only in the startup process. After the receipted
non-empty confirmation, startup mints the one-shot launch, hands its upstream
handles and union guard to the runtime, and transfers one-shot access:
the package-private `withMCPLaunch` method refuses afterwards (it is not exported and has no runtime-facing surface). Upstream credentials never leave the startup
process; they appear in no environment, argv, file, log or diagnostic.

The child bridge process (`ssjack mcp`) exposes the confirmed remote tools as
namespaced stdio MCP tools on the existing single per-launch
`ssjack` server. The startup-process runtime internally handles exactly three
bounded keeper operations (`mcp_remote_bindings`, `mcp_remote_describe`,
`mcp_remote_call`; `internal/mcpbridge/internal/supervisor/bounds.go:24-27`), but the child's
channel wire admits only `describe` and `call` per binding
(`internal/mcpchannel/channel.go:240-260`): binding ordinal selection is
server-side and never caller-selected, with one broker per confirmed binding.
The brokers are NEW per-binding pinned-TLS loopback listeners
(`internal/mcpchannel`): up to 16 independent listeners with pinned
certificates, a per-binding random session token with bootstrap TTL, and a
mandatory token-only output guard. These brokers are distinct from
the existing one-use SSH bootstrap keeper and from the per-launch keeper
session. Nothing is registered beyond those channels; there is no persistent
or global client config, no
URL/account/header/method selection, and only the frozen selected bindings are
visible.

`ssjack mcp` also performs a read-only consistency check of the fixed
`<cwd>/.mcp.json`, using the cwd established by normal launch. The literal
`mcpServers.ssjack` entry must use `command: "ssjack"`, `args: ["mcp"]`,
optional `type: "stdio"`, and must not contain `env` or `cwd`. Normal launch
writes this fixed entry only when the file is absent; an existing file is never
rewritten. This check is not an authenticated client-origin binding: it does
not establish which client, configuration source or executable invoked the
bridge, attest `PATH`, or exclude alternate/global/CLI config. Same-user
processes can inspect the bootstrap environment and change configuration after
the read (TOCTOU). The bridge captures reserved bootstrap/channel values, then
scrubs its own environment before config/channel early returns; this is partial
reduction of bridge/descendant early-return custody, not erasure. The parent
harness still holds bearer environment values, and its generic launcher cannot
prevent unrelated harness children from inheriting copied values. A cooperative
attach-only handoff and trusted config-origin binding remain missing.

The per-launch keeper's initial attachment deadline defaults to 2 minutes and
is configurable up to 10 minutes. Each per-binding local channel descriptor
expires after the same time: it limits only the first attachment. An attached
channel and its upstream connection live until the session ends. These bounds do
not prevent environment inspection or inheritance.

Sessions are lazy: no upstream network occurs before the child bridge first
asks. On first use, the runtime prefers stateless protocol `2026-07-28` through
the pinned SDK's `server/discover`, with at most two bounded discover attempts
(one SDK retry). Discovery refusal falls back to initialize-era negotiation,
offering pinned `2025-06-18`; negotiated `2025-03-26` and `2024-11-05` are also
accepted. Modern requests carry the protocol version in `_meta` and MCP headers,
without session IDs; initialize-era peers retain session-ID and negotiated-version
semantics. The stateless era has no ping; neither era has a GET listener/subscriptions,
session resume, automatic tool-call replay or SDK multi-round-trip support.
Inventory is still discovered once per binding and frozen for the launch; child
stdio behavior is unchanged.

Bounds: at most 16 bindings and 64 tools per binding; upstream tool names at
most 48 bytes, upstream descriptions at most 4096 bytes (plus at most 384 bytes
of origin prefix) and schemas at most 16 KiB;
child arguments at most 48 KiB raw (canonical re-encode at most 56 KiB); masked
results at most 64 KiB; a 20 s per-operation budget below the 30 s broker
client deadline; and an 18 s bound on first-use initialization. Pagination
cursors, empty, partial, oversized or invalid-name inventories permanently
refuse that binding with fixed diagnostics; nothing is silently truncated.

The parsed-result guard masks text content, structured-content string leaves,
structured-content numbers and inventory prose. A number whose written or plain
decimal form holds a known literal is delivered as a masked JSON string; booleans
and nulls are unchanged, and a number already rounded by upstream decoding cannot
be matched. Every describe and call takes the current output snapshot of the
session, the same provider that guards SSH jobs, so credentials added or changed
after startup are masked too. If that snapshot is unavailable (for example during
a pending owner edit), the operation is refused; a call is not sent upstream. The
cached inventory is masked again on each delivery, with a snapshot taken after any
wait for the upstream. The child bridge stores only tool names and their handlers:
every `tools/list` fetches the masked metadata again and leaves out the tools of a
connection it cannot refresh. A schema number that would be masked refuses the
inventory, like a schema string. Listing refreshes and calls share the launch's
budget of 4096 requests.

For each selected connection, the literals are the credential, the transmitted
header values and their JSON-escaped, URL, base64 and hex spellings. In a URL or
hex echo of a whole `Authorization` value the secret part is masked and the
encoded scheme name may remain. Outgrowing
any guard bound refuses the launch; no form is silently dropped. These are still
known literals only: split, re-encoded or otherwise transformed values pass.

Each tool description starts with a fixed ssjack prefix naming the server and
account as the owner database records them, followed by the text from the remote
server. At startup the owner sees one line per connection on stderr mapping the
tool name prefix to that server and account. Full-mode
CLI startup installs `launch.Options.PrepareOutput`; `launch.Run` creates an
opaque snapshot for its per-launch keeper token and invokes this callback before
`EnsureMCP` and `broker.Listen`. The callback combines that snapshot with the
current fail-closed output-guard provider. When the bridge runtime is present,
`ConfigureOutput` installs the union of that known-output snapshot, per-binding
channel tokens and the keeper token before the first keeper message. This
wiring is present for every full-mode CLI launch; the callback/provider path
also fails closed if output-guard setup is not completed. The snapshot contains
no token getter or printable token value. The known-output guard covers
transmitted credential literals, including Basic's encoded component. Under
trusted-terminal `--no-output-filter`, the caller-supplied known-literal portion
is disabled (including known upstream literals), while channel and keeper
tokens, fixed diagnostics and all size bounds remain mandatory. Non-text
content is replaced by the fixed placeholder. Schema strings and object keys
whose masked form would differ are refused, never rewritten, because rewriting
could change control semantics; this is a bounded refusal, not a generic DLP
layer. SDK transport and error bodies stay behind fixed diagnostics
(`remote MCP tool call failed` and similar). Failed or timed-out calls are
never automatically replayed; an explicit later model call is a new bounded
request. The answer to a failed call says that it may have taken effect.

A failed call ends the connection to a server that is not mcp-jack. The keeper
then opens a new one in the same place (`Runtime.Renew`): the ordinal, the local
channel and the tool names stay, the old connection is closed first, and a new
capability is minted from the current database entry. A call made meanwhile is
answered as not sent. A connection whose server gives no tools at the start is
opened again the same way. A connection the owner detached is never renewed.

Shutdown order: keeper disconnect (handler-context supervision) or harness exit
cancels and joins SDK sessions first, then the launch close callback joins the
HTTP owners and clears credentials, then the existing credential owner cleanup
runs (capture, service, owner). Incomplete cleanup retains
state and reports the fixed failure; no grant is reissued. Of the failures,
unfinished joins and launch-callback failures are retryable with a later
Close using a fresh context, while terminal slot cleanup errors are retained
and every later Close reports the fixed failure; the close error of a connection
that was renewed since then does not count
(`internal/mcpbridge/internal/supervisor/lifecycle.go` `cleanupWorker`/`cleanupAttemptRun`).

The runtime's output guard combines per-binding local channel-bootstrap
tokens, the per-launch keeper bootstrap token, and the caller-supplied
known-literal snapshot. Full-mode CLI startup wires the opaque keeper-token
snapshot through `launch.Options.PrepareOutput`; `launch.Run` invokes it before
`EnsureMCP` and `broker.Listen`. The setup callback installs the token snapshot
in the dynamic fail-closed guard provider and, when an MCP bridge runtime is
present, calls `ConfigureOutput` with the known-output/channel-token snapshot
and the keeper-token snapshot before the first keeper message. This callback is
installed for every full-mode CLI launch. No token string is exposed by the
callback. `--no-output-filter` disables only the caller-supplied known-literal
portion; channel-token and keeper-token masking remain mandatory. This is a
source-level wiring description, not evidence that runtime tests or CI have
executed.

Each binding is a distinct namespace, session and failure domain. The local
transport to the child is the new per-binding pinned-TLS loopback brokers
described above (one-use token, pinned TLS, loopback peer check), distinct
from the SSH bootstrap capability.

Number precision boundaries: call arguments are decoded and re-encoded by
`internal/mcpjson` with `json.Number` before reaching the SDK, so integers in
model-supplied arguments are not widened to float64 by the bridge. Upstream
structured results are decoded by the pinned SDK, whose own decoding may apply
float64 semantics; the child bridge re-extracts `structuredContent` as raw
JSON lexemes from the parent's masked result
(`cmd/ssjack/internal/remotemcp/mcp_command.go` `remoteMCPTool`), so lexemes are preserved from the parent's
output through the child to the harness — not necessarily from the upstream
wire.

Native source covers twelve startup-selector paths (`continue`, remembered
receipt, empty, no-record, absent-directory, cancel, Esc, Ctrl-C, stale
ciphertext, nonterminal refusal, issue refusal and prepared-launch/no-output-
filter) plus five real connected bridge scenarios. Connected tests exercise
selected credentials over a private TLS fixture, output guarding and the
trusted-terminal bypass, active-call cancellation without replay, empty-choice
and cancellation boundaries, and observed cleanup before positive markers. The
prepared-launch scenario dials and closes the native owner IPC endpoint, verifies
post-cleanup refusal, and checks one-shot access and retained launch-guard
cleanup. The connected harness verifies rejected one-use reconnect while the
original session remains usable. Echoes of the one-use channel and per-launch
keeper tokens must be masked in text and structured output even under bypass;
the harness also checks that password/route material does not cross the child
boundary. These are authored source checks, not executed runtime receipts: exact-SHA public CI on
all three OSes is pending owner CI. They do not assert native expiry/revocation
flows, HTTP-disconnect rollback, or that the SDK joins every goroutine. Runtime
acceptance at `6913e5f` and archive receipts at `07290ca` are historical,
verified CI receipts for distinct earlier sources; dedicated #359 remains pending.

## Result text of the ssjack tools

On the ordinary/fallback job-ID path, every tool the ssjack bridge itself offers (`remote_targets`, `remote_exec`,
`remote_read`, `remote_cancel`, `app_list`, `app_exec`, `app_read`,
`app_cancel`, `remote_upload`, `remote_download`, `transfer_status`,
`transfer_cancel`, and the declarative `resource_plan` and `plan_apply`)
answers with plain text, so that a result in the chat is never a raw JSON
object. The result is one text content block with no structured content, and the
tool declares no output schema (the bridge registers its handlers with the SDK's
`any` output type and builds the result itself). The text is English and
stable; job ids, offsets, hashes, error classes, target names and application
names are printed in full and untranslated. The transfer tools are specified in
`FILE-TRANSFER.md` ("Result text"). The results of tools proxied from a remote
MCP server are not rewritten by the bridge.

A client that declares the MCP tasks extension (`io.modelcontextprotocol/tasks`) on revision 2026-07-28 receives a task handle for `remote_upload` and `remote_download` and follows it with its own `tasks/get`, `tasks/cancel` and `tasks/update`; the final task result is exactly the `transfer_status` text those tools produce (FILE-TRANSFER.md, "MCP tasks"). For `remote_exec` and `app_exec`, a call whose own metadata declares that extension at revision 2026-07-28 or later receives a task handle and follows it with `tasks/get`; every other client keeps the job-id path. The bridge advertises the extension in `server/discover` (and in a legacy `initialize` answer); a `tasks/get`, `tasks/update` or `tasks/cancel` answers `-32601 method not found` on an earlier revision, and `-32021` when a 2026-07-28 request does not declare the extension.

- `remote_targets`: `N approved targets:` (`1 approved target:`) and one
  `- <name>` line per target; `No approved targets.` when empty.
- `app_list`: `N registered applications:` (`1 registered application:`) and one
  `- <name> (profile <profile>[, container <container>])` line each; an empty
  list is `No applications are registered.` followed by `Hint: <hint>` (the
  keeper's hint, for example that the owner starts the keeper with `--app DIR`).
- `remote_exec`, `app_exec`: `Started job <job_id>`, then
  `Read output with remote_read|app_read job_id=<job_id>; use wait_seconds 20 to wait for it.`
- `remote_cancel`, `app_cancel`: `Cancelled job <job_id>` (a cancellation was requested while the job had not ended; if it finishes at the same moment, its own outcome is retained), or
  `Job <job_id> had already finished` (the job was no longer running: done, failed, timed out or already cancelled; its recorded state and output are unchanged).
- `remote_read`, `app_read`: the lines below, in this order.
  1. `Job <job_id>: running` or `Job <job_id>: done (exit code <n>)`.
  2. `Error: <message>` when the job ended with an error (one line).
  3. For stdout, then stderr, when the chunk is not empty, a block (below).
  4. `No new output.` when both chunks are empty.
  5. `Warning: <stream> output was lost to buffer overflow; the chunk starts at the oldest retained byte.`
     for each stream with a lost flag.
  6. `Next: stdout_offset=<n> stderr_offset=<n> · more: stdout=yes|no stderr=yes|no · lost: stdout=yes|no stderr=yes|no`
     The offsets are the next offsets to pass to the following call;
     `more` yes means output remains to drain; `lost` yes means the buffer
     overflowed. The job is complete when the first line says `done` and both
     `more` flags are no.
- Errors, including a refused `wait_seconds` (`wait_seconds must be between 0 and 25`),
  are the message alone as the text, with the MCP error flag set.

An output chunk is shown verbatim between a label line and an end marker line:

```text
stdout (bytes 0-237):
<the chunk text, line breaks included>
[end of stdout]
```

The range is half open: it starts at the offset the chunk begins at and ends at
the offset after it, which is also the next offset. The marker is
`[end of stdout]` or `[end of stderr]`. A line break always separates the chunk
text from the marker, so everything between the label line and that line break
is the chunk, exactly. When the chunk text contains the marker string, the
marker gets a number (`[end of stdout 2]`, `[end of stdout 3]`, ... the first
one the chunk does not contain) and the label names it:

```text
stdout (bytes 0-19, end marker "[end of stdout 2]"):
```

The text shown has invalid UTF-8 replaced with U+FFFD. A chunk that is not valid
UTF-8 is followed by a line carrying its original bytes, because offsets count
original bytes:

```text
stdout base64 (bytes 0-12): <standard base64 of the original chunk>
```

The same guards as before apply to the output (known credentials are masked
before the text is built). `bridge.ParseResult` is the reference reader of this
format; the conformance tests use it, so they check the text a model sees.

The declarative tools are flat. `resource_plan` is
`Plan <plan_id> created`, `Digest: <digest> · Expires: <expires_at>`,
`Precondition: <revision>` (`none` when absent), `Effects: <n>` (`none` when
empty), one `- <class>: <summary_id>[ (destructive)]` line per effect and
`Next: apply it with plan_apply plan_id=<plan_id> and a new request_id.`
`plan_apply` is `Operation <operation_id>: <state>` and, when the keeper
reports one, `Delivery: <status>`.

## Compatibility and acceptance

New readers load old payloads without `remote_mcp` as an absent directory. New
records are emitted only when the section is present. Nested unknown fields and
dangling SSH selection contexts refuse; there is no lossy decode-and-save path.
Older strict readers reject the additional root field rather than removing it.
No external container/profile/project version is changed by this addition.

Test source covers canonical round trips, unknown fields, URL/header restrictions,
credential ownership and cleanup, metadata isolation, per-account selections,
rename stability and stale/disabled/deleted choices. Vault test source covers owned
metadata and atomic size refusal. The mandatory production directory test source
also checks encrypted MCP persistence and real-profile reload, and the mandatory
production capture test source drives the authenticated real-ciphertext origin
path. These tests are not substitutes for cross-process runtime and native bridge
acceptance, and no CI acceptance result is asserted here. The owner parity suite
includes all MCP management pages and compares private MCP effects as well as the
existing SSH effects. Additional owner tests exercise cancel, rejected secret or
confirmation prefills, stale displayed revisions and wrong removal confirmations.
A passing action/form registry is not exhaustive coverage of every state or error.
