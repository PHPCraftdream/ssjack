# Trusted selected-text adapters

The Linux/amd64 text-adapter CLI supports separately approved forward hydration
and reverse selected-copy contexts. It is not the general `app_*` transport or
the fixed synthetic confidential-delivery route. The v1/v2 consumer/root-keeper/SSH
path is verified by the [consumer conformance kit](../CONSUMER-CONFORMANCE.md),
which every ssjack CI tier runs against a synthetic consumer and which an
external consumer can run against its own CLI. An earlier external-consumer
receipt is [full CI 41796602948](https://github.com/PHPCraftdream/ssjack/actions/runs/41796602948)
on ssjack `0576409`. This does not prove production enrollment, interactive grant/unlock prompts,
consumer adoption, crash durability or unknown-secret detection.

## Human setup and CLI entry

The application-store installation, authority setup and verified SSH credentials
must already exist. There is no automatic enrollment or permission inferred from
paths, hashes, references or CLI options.

```sh
ssjack --vault DATABASE --server production --account automation text-adapter identity
```

Identity inspection unlocks the database in a non-root terminal outside a broker
session and prints only the selected opaque credential binding. Direct key accounts bind the
public SSH identity; password or proxied accounts use a domain-separated private
keyed binding, not a public password hash. The proxied binding includes the exact
server route and private authentication, so route/auth changes require matching
new approval. See [proxy settings](../PROXY.md). A change to credentials/connection identity
requires an appropriate new grant; an ID is not authorization.

Root independently verifies and confirms the finite exact grant interactively:

| Direction / version | Register | Revoke | Non-root serving command |
| --- | --- | --- | --- |
| Forward v1 | `text-adapter register` | `text-adapter revoke GRANT_ID` | `text-adapter serve GRANT_ID HARNESS [ARGS...]` |
| Reverse v1 | `text-adapter register-reverse` | `text-adapter revoke GRANT_ID` | `text-adapter serve GRANT_ID HARNESS [ARGS...]` |
| Forward v2 | `text-adapter register-stream` | `text-adapter revoke-stream GRANT_ID` | `text-adapter serve-stream GRANT_ID HARNESS [ARGS...]` |
| Reverse v2 | `text-adapter register-reverse-stream` | `text-adapter revoke-stream GRANT_ID` | `text-adapter serve-stream GRANT_ID HARNESS [ARGS...]` |

The grant binds recipient UID, store directory identity and path, installation
and encoded snapshot hashes, resolved credential-record ID/binding, exact absolute
file, command, direction, UTC expiry and 1–16 canonical refs from one store/snapshot.
The human must verify what the command does: exact file metadata is not a shell
substitution or proof that effects are limited to that file. Registration fields
and approval are read interactively, not accepted as model-supplied authority.

Serve prompts privately for the credential database and installation unlock,
validates the grant and launches the harness with only temporary endpoint/token/pin
bootstrap. It exposes exactly one direction. Forward grants do not permit reads;
v2 has a separate registry and never falls back to v1 or raw execution tools.
Named startup selectors resolve stable credential IDs inside the authenticated
load. Keep credentials out of argv, environment, tool calls and logs.

## Template pinning and required references

Both settings are optional fields of the root grant. A grant without them is
read as before and no new registry format is introduced. A registry that uses a
field is refused by an older ssjack.

- `template_sha256` (forward v1 and v2): lowercase SHA-256 of the exact template
  bytes, entered at registration and shown for approval. The template holds only
  references, so its digest discloses no value. Another template is `withheld`
  before any selected value is read; v2 checks it at Prepare and again, on the
  complete buffered template, at Execute. Without this field **the recipient
  chooses where every approved secret is placed**, including a place the target
  application publishes or executes; registration prints a warning.
- `optional_references` (reverse v1 and v2): the approved references that may be
  absent from the source. Registration asks for their numbers. Every other
  reference is required, and a copy without any replacement is refused even when
  all are optional; see [reverse copy](TEXT-REVERSE-COPY.md).

## Target file and remote command

The approved command alone decides how the target file is written and which
permissions it gets; ssjack only supplies stdin. A plain `cat > FILE` creates a
new file with the remote umask (often world-readable) and truncates the live
file before the input is known to be complete. After `unknown` such a file may
be truncated and hold a part of the secrets, and an interrupted input looks like
a normal end of file to the command. Prefer a command of this shape, with a
completeness check that fits the file format:

```sh
umask 077 && t=$(mktemp /etc/app/.config.XXXXXX) && trap 'rm -f "$t"' EXIT &&
  cat > "$t" && app-check-config "$t" && mv "$t" /etc/app/config
```

`mktemp` in the target directory keeps `mv` atomic. The new file has mode 0600
and the writer's ownership; set a different mode or owner explicitly before
`mv`. The check must reject a truncated input: ssjack sends no length or digest
to the remote side.

## Forward v1 transport

The dedicated pinned-HTTPS MCP listener advertises `transport_info` and only
`text_hydrate`; no generic `transport_start/input/read/cancel` tools are exposed.
The request has exactly this shape:

```json
{"operation_id":"AAECAwQFBgcICQoLDA0ODw","file":"/approved/config","mode":"hydrate-v1","template":"caller-selected text with approved exact canonical references"}
```

`operation_id` is canonical unpadded base64url for 16 bytes. The file must equal
the grant. Template input is valid UTF-8 without NUL, at most 32 KiB; a `$ssjack`
occurrence that is not an approved canonical reference is `withheld` before the
command runs, as in v2. Mappings come from the
grant, not from caller authority. At most one valid operation is attempted per
capability. There is no durable cross-process retry ledger.

Bounds: ≤16 refs, ≤1 MiB aggregate selected values, ≤1 MiB hydrated output, and
a maximum 60-second operation lifetime bounded by grant expiry/caller deadline.
SSH consumes transformed stdin; stdout/stderr are discarded.

The response is status-only: `withheld`, `received` or `unknown`. `withheld`
means no runner invocation. `received` requires complete input, successful remote
exit and final checks; it is not adoption or storage-durability evidence.
`unknown` includes effects followed by cancellation, a late failure or a lost
reply. Never automatically retry or restart an uncertain operation.

## Reverse copy and large-text streaming

[Reverse v1](TEXT-REVERSE-COPY.md) runs only its independently approved read
command, keeps raw stdout private, and returns a validated reference-only copy
bounded to 1 MiB. It does not rewrite the source. The complete encoded reverse
response has an independent 25,231,360-byte limit; clients validate the full body
before exclusive publication.

[V2 streaming](TEXT-STREAM-HTTP.md) uses Prepare/Execute source binding for forward
delivery and a distinct reverse-copy listener. Bounded 32 KiB chunks, ≤64 MiB
decoded input/output, ≤4096 data frames, ≤96 MiB wire, ≤16 refs and ≤1 MiB selected
values are separate from v1's limits. Reverse output remains tentative until the
complete counters, final checks and EOF permit exclusive local publication.
The consumer opts in through `--stream-references PATH`, one valued option on
its deploy or backup subcommand; no split flag pair or automatic protocol fallback.
Restore uses a separate forward grant and captured exact reference-only text.

## Literal mapping and trust

Replacement is literal, leftmost-longest, nonoverlapping, single-pass and
nonrecursive. Inserted output is not rescanned. Equal/ambiguous mappings, empty
mapped values and unsupported marker-bearing values refuse. It is not automatic
JSON/YAML quoting, URL decoding, a template language or a detector of unknown or
derived secrets. Scope, mapping completeness, escaping, consumer compatibility
and approved final target plaintext storage remain operator responsibilities.

Root, recipient/same-UID processes, trusted runtime and kernel are trusted
boundaries. Captured external refs retain exact versions; owner snapshot updates
do not reinterpret them as latest. New snapshots do not extend old grants.
See the [consumer conformance kit](../CONSUMER-CONFORMANCE.md), [framing](TEXT-STREAM-FRAMING.md)
and [HTTP APIs](TEXT-STREAM-HTTP.md) for source-specific evidence and exact limits.
