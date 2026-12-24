package help

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

type commandHelp struct {
	Name     string
	Usage    string
	Summary  string
	Details  string
	Examples []string
}

var commands = []commandHelp{
	{"--no-output-filter", "ssjack --no-output-filter [OPTIONS] run HARNESS [ARGS...]", "Disable only the additional MCP known-literal output guard for one launch.", "Trusted input and warning terminals outside broker sessions are required, followed by normal vault authorization and a conspicuous warning. Full-mode explicit run only; no environment setting or MCP runtime toggle. Model output can reveal known credentials when disabled. Encryption, permissions, grants, private delivery boundaries, fixed diagnostics and application bootstrap-token masking remain enabled. Human SSH/PTY/editor input/output is always unfiltered, with or without this option. Default matching is byte-exact, not generic DLP for unknown, encoded, derived or partial values. Put this global option before run, never in MCP configuration.", []string{"ssjack --no-output-filter run HARNESS", "ssjack help --no-output-filter"}},
	{"--vault-password", "ssjack --vault-password VALUE [OPTIONS] COMMAND", "Supply the existing database unlock password instead of a prompt.", "Explicit disclosure risk: argv may be visible in shell history/process inspection; environment is readable to sufficiently privileged processes. Priority: --vault-password, then SSJACK_VAULT_PASSWORD, then hidden terminal input. Empty values and duplicate flags refuse, without fallback. The environment variable is removed before child startup; the root option is not forwarded to the harness. This does not erase parent-shell environment, OS argv or historical copies. Existing vault unlock only: new passwords, imported keys and action confirmations retain separate terminal prompts. Owner/interactive/SSH terminal requirements remain. Put global options before COMMAND, never in MCP configuration.", []string{"ssjack help --vault-password"}},
	{"--interactive", "ssjack [--vault FILE] --interactive [--server NAME [--account NAME]]", "Open the Bubble Tea connection picker and owner console.", "Trusted terminal only; directory schema v2 required. Unlocks the database once, lists named human SSH points and never connects automatically, even for one point. Enter connects with verified pins; selectors only focus a page. Servers/accounts accept key-file or hidden-password credentials. Edit SSH proxy sets a shared SOCKS5 or HTTP CONNECT route with optional encrypted auth; no environment proxy or direct fallback. Proxy-hop authentication is unencrypted; destination SSH pins remain mandatory. Global and server secrets are kept in this database. Export is encrypted by default; deliberate plaintext requires EXPORT PLAINTEXT. Import reads either owner ZIP format in RAM, previews conflicts and requires IMPORT; no silent overwrite. Pending change retries a failed save and resumes or aborts an import; the import plan is RAM-only. Linked values are Linux-only. If SSH stdin cannot be released (notably Windows VT consoles), close safely and restart instead of resuming the menu. Missing commands and TTY detection never open it.", []string{"ssjack --interactive", "ssjack --vault .ssh/directory.ssjack.ktav --interactive --server production --account operator"}},
	{"--server", "ssjack --server NAME [--account NAME] ssh|check|rotate|run HARNESS", "Select an exact named server and SSH account.", "Requires the directory payload schema. --account requires --server; --server conflicts with -p/--profile. Unknown names refuse. Outside the menu an omitted account is inferred only for a server with exactly one account; ambiguity refuses. Named selectors do not apply to database-edit commands. In --interactive they focus a page and never connect automatically. Name resolution is not authorization.", []string{"ssjack --server production --account operator ssh", "ssjack --server production --account automation run claude -c"}},
	{"--account", "ssjack --server NAME --account NAME COMMAND", "Select one named SSH login identity on a server.", "Names are exact and case-sensitive. Accounts share their server endpoint and verified host pins but retain separate key/password credentials, usage and SSH policy. --account without --server refuses. Manage accounts in --interactive; these flags do not create users or grant server privileges.", []string{"ssjack --server production --account operator check", "ssjack --interactive --server production --account operator"}},
	{"--no-ssh", "ssjack --no-ssh [OPTIONS] run HARNESS [ARGS...]", "Launch a harness with remote MCP connections only, without an SSH account.", "The selector shows the remote MCP connections of the database; at least one must be chosen (not with --allow-credential-import), and the choice is remembered. No SSH command, transfer or registered application is available, so -p, --server, --app, --app-route-for and --transfer-root refuse. An mcp-jack connection that uses SSH as its tunnel still works. A database without any SSH account starts this way without the option.", []string{"ssjack --no-ssh run claude", "ssjack help vault init"}},
	{"--allow-credential-import", "ssjack --allow-credential-import [OPTIONS] run HARNESS [ARGS...]", "Let the harness add credentials from files to the database in this session.", "Offers the MCP tools credential_import_jack, credential_import_ssh and credential_import_secret. The model names a file; the keeper reads it, so the value enters neither the call nor the answer. An import only adds: nothing stored is replaced, removed or shown. SSH accounts are stored for agents only. A new key or SSH account is not used in this session; you choose it when you start the next one, so check its address and host key fingerprint first. A new secret can be used at once by writing {{KEY}}. The source files are not deleted, and a harness that can read them can also read their content. With this option a session may start without any connection.", []string{"ssjack --allow-credential-import run claude"}},
	{"--mode", "ssjack --mode full|declarative [metadata options] run HARNESS [ARGS...]", "Choose the keeper dispatch boundary explicitly.", "full is the default shell-capable remote/app surface. --mode declarative selects the partial metadata-descriptor path, not the general proposed driver runtime. Optional absolute --enrollment-metadata, --policy-snapshot and --enrollment-identity files load partial non-authorizing descriptors; policy requires metadata and identity requires both. They enable no general driver or secret getter. The separate Linux/amd64 declarative command has its own finite root-granted synthetic slice. Modes never fall back to full after refusal.", []string{"ssjack --mode declarative run claude -c", "ssjack --mode declarative --enrollment-metadata /approved/enrollment.json run claude -c"}},
	{"declarative", "ssjack declarative setup | register | revoke | run HARNESS [ARGUMENTS...]", "Manage or run the restricted Linux synthetic metadata slice.", "Linux/amd64 only. setup/register/revoke require root and independent interactive scope confirmation outside a model session. run exposes only resource_plan and plan_apply for synthetic cache metadata and never releases secrets or hydrates placeholders into native application configuration. Model tools expose no arbitrary executable, path, or network access. A receipt is not adoption; adoption status is unknown and there is no safe retry after an uncertain receipt. Synthetic/root acceptance is regression evidence for the checked source, not production enrollment or adoption.", []string{"ssjack declarative setup", "ssjack declarative register", "ssjack declarative run claude -c"}},

	{"ssh", "ssjack [--vault FILE] [-p PROFILE] ssh", "Open an interactive SSH session with named credentials.", "Requests the vault secret, verifies the stored server pins, then opens a PTY. No external SSH executable or agent is used. Human usage must be permitted by the record.", []string{"ssjack ssh", "ssjack --vault .ssh/work.ssjack.ktav -p work ssh"}},
	{"run", "ssjack [options] run HARNESS [ARGUMENTS...]", "Launch a coding harness with the connections and secrets you choose.", "Requests the vault secret once, then lists the SSH accounts, remote MCP connections and secrets of the database: Space marks, a marks a section, / finds, Enter starts. The harness gets only the marked entries; the choice is remembered in the database. There is no list when there is nothing to decide. The MCP bridge receives a single-use capability, not the private key or vault secret. Everything after HARNESS belongs to that program, including --help. Agent usage must be permitted by the record.", []string{"ssjack run claude -c", "ssjack -p work --bootstrap-timeout 5m run claude -c"}},
	{"list", "ssjack [--vault FILE] list", "List credential names without exposing private keys.", "Requires interactive vault authorization. Labels are printed in sorted order.", []string{"ssjack list"}},
	{"show", "ssjack [--vault FILE] [-p PROFILE] show", "Show connection metadata, usage, and server fingerprints.", "Intentionally displays decrypted metadata, never private key bytes. Consider terminal recording and redirected output.", []string{"ssjack show"}},
	{"add", "ssjack [--vault FILE] [-p PROFILE] add [--generate-key]", "Create a named credential record interactively.", "Prompts for address, SSH user, verified server public key, and intended usage. By default imports a key file. --generate-key derives Ed25519 locally from the unlocked heavy-profile master and fresh parameters, saves private bytes only in the vault, then prints the public key and a restrict,pty installation command. No remote account or standalone key file is created.", []string{"ssjack add", "ssjack -p work add --generate-key"}},
	{"edit", "ssjack [--vault FILE] [-p PROFILE] edit", "Edit a record without a plaintext editor or temporary file.", "Hidden field input; Enter keeps the current value. Key and pin replacement are explicit. An invalid edit does not commit the record.", []string{"ssjack edit"}},
	{"remove", "ssjack [--vault FILE] [-p PROFILE] remove", "Remove a credential record after confirmation.", "Requires the vault secret and typing the record name. Backups and remote authorized_keys are not modified; removal is not secure erasure of older copies.", []string{"ssjack remove"}},
	{"check", "ssjack [--vault FILE] [-p PROFILE] check", "Verify SSH reachability, server pins, and authentication.", "Opens and closes an SSH session without running a remote command or requesting a PTY. Requires the vault secret; does not accept unknown host keys.", []string{"ssjack check"}},
	{"doctor", "ssjack [--vault FILE] doctor", "Inspect local credentials, permissions, MCP, and UI readiness.", "Requires the vault secret for full validation. Reports findings without changing settings, installing plugins, opening SSH connections, or launching a harness.", []string{"ssjack doctor", "ssjack --vault .ssh/work.ssjack.ktav doctor"}},
	{"rotate", "ssjack [--vault FILE] [-p PROFILE] rotate", "Stage a new key, verify its remote login, then switch the record.", "For a POSIX account using ~/.ssh/authorized_keys. Saves encrypted recovery files first and requires explicit confirmation before adding the new public key. Old remote keys are never removed automatically. A failed verification never switches the vault record.", []string{"ssjack rotate"}},
	{"key", "ssjack [--vault FILE] key COMMAND", "Import, export, or display a record's SSH key.", "Private exports are encrypted OpenSSH files with a distinct passphrase. No private key is printed or exposed through MCP.", []string{"ssjack key public", "ssjack help key export"}},
	{"key public", "ssjack [--vault FILE] [-p PROFILE] key public", "Print only the client's OpenSSH public key.", "Requires interactive vault authorization. Safe to redirect the public output; the secret prompt is written to stderr.", []string{"ssjack key public", "ssjack key public > home.pub"}},
	{"key import", "ssjack [--vault FILE] [-p PROFILE] key import FILE", "Replace a record's private key from an OpenSSH, PEM, or ssjack file.", "Preserves address, user, usage, and server pins. Source files are never rewritten or deleted. A plaintext source remains plaintext outside the vault. Install the new public key on the server separately if identity changes.", []string{"ssjack key import existing-key.pem"}},
	{"key export", "ssjack [--vault FILE] [-p PROFILE] key export FILE", "Create a new encrypted OpenSSH private-key file.", "Requires a confirmed, nonempty passphrase different from the vault secret. Existing output paths are refused. Standard OpenSSH protection is not the custom Argon2id/1000-layer profile; use vault backup for disaster recovery.", []string{"ssjack key export home.openssh"}},
	{"policy", "ssjack [-p PROFILE] policy show|edit", "Inspect or edit encrypted SSH algorithm preferences.", "Values are never persisted in plaintext configuration or passed in argv. Only safe SupportedAlgorithms entries from the pinned SSH library are accepted; this does not change container encryption.", []string{"ssjack policy show", "ssjack -p work policy edit"}},
	{"policy show", "ssjack [-p PROFILE] policy show", "Display this profile's SSH preferences after authorization.", "Empty preferences mean safe compiled defaults. This intentionally displays metadata to the authorized terminal.", []string{"ssjack policy show"}},
	{"policy edit", "ssjack [-p PROFILE] policy edit", "Edit host-key, key-exchange, cipher, and MAC lists without echo.", "Enter keeps the value, default resets it, comma-separated safe identifiers set preferences. Duplicates/unsupported/insecure choices fail before save; profile-name confirmation is required.", []string{"ssjack -p work policy edit"}},
	{"hostkey", "ssjack [--vault FILE] hostkey COMMAND", "Inspect or explicitly replace trusted server keys.", "These are server identity pins, not the client's login public key. No network scan or automatic trust acceptance is performed.", []string{"ssjack hostkey show", "ssjack help hostkey replace"}},
	{"hostkey show", "ssjack [--vault FILE] [-p PROFILE] hostkey show", "Display the trusted server-key fingerprints.", "Reads only the encrypted database after vault authorization; does not connect to the server.", []string{"ssjack hostkey show"}},
	{"hostkey replace", "ssjack [--vault FILE] [-p PROFILE] hostkey replace FILE", "Replace server pins with an independently verified public key.", "FILE must contain one bare OpenSSH server public key. Shows old and new fingerprints and requires typing the new fingerprint before committing. Never use this to bypass an unexplained key mismatch.", []string{"ssjack hostkey replace verified-server-key.pub"}},
	{"vault", "ssjack [--vault FILE] vault COMMAND", "Manage the encrypted database as a whole.", "Record commands are top-level: list, show, add, edit, remove. Use --interactive for directory/accounts/secrets, owner ZIP export/import and retained-session recovery. Backups preserve complete ciphertext. migrate imports plaintext metadata and upgrade changes the outer container; installation performs none automatically.", []string{"ssjack vault init", "ssjack help vault restore"}},
	{"vault migrate", "ssjack [-p PROFILE] [--vault FILE] vault migrate LEGACY_FILE", "Import one legacy connection into the encrypted profile database.", "Requests terminal authorization, imports private key bytes and only server pins already trusted for the exact address, preserves originals, refuses profile overwrite, and snapshots an existing database. Normal startup never reads this file.", []string{"ssjack vault migrate .ssh/ssjack.ktav", "ssjack -p work vault migrate legacy-work.ktav"}},
	{"vault init", "ssjack [--vault FILE] [-p PROFILE] vault init [--generate-key | --no-ssh]", "Create a new encrypted database with a confirmed secret.", "The parent directory must exist. Creates directory payload schema v2 directly, with a complete initial server named main unless -p selects another and one account named main. The credential profile keeps that same server name. --generate-key creates Ed25519 in memory using the new database master instead of importing a key file; public-key instructions appear only after encrypted save. No invalid empty profile is saved; existing files and symlinks are not overwritten. --no-ssh creates a database without any SSH account, for remote MCP connections only; add an account later with ssjack add or --interactive.", []string{"ssjack vault init", "ssjack vault init --no-ssh", "ssjack -p work vault init --generate-key"}},
	{"vault upgrade", "ssjack [--vault FILE] vault upgrade", "Explicitly upgrade a v1 database to opaque v2.", "Authenticates the original and verifies the new encrypted payload before UPGRADE confirmation. Preserves exact encrypted v1 bytes before revision-checked replacement. Already-v2 databases are authenticated and left unchanged. Ordinary edits retain the loaded format; backups are never silently upgraded. Older binaries need the preserved v1 copy.", []string{"ssjack vault upgrade", "ssjack --vault .ssh/work.ssjack.ktav vault upgrade"}},
	{"vault passwd", "ssjack [--vault FILE] vault passwd", "Re-encrypt the database with a new confirmed secret.", "Requires the current secret, then a confirmed new secret. Uses fresh public parameters. Existing backups retain their old secret and protection.", []string{"ssjack vault passwd"}},
	{"vault backup", "ssjack [--vault FILE] vault backup FILE", "Verify and copy the complete encrypted database to a new file.", "Checks authentication and schema before copying ciphertext. Refuses overwrite. No private data is written as plaintext.", []string{"ssjack vault backup backups/home.ssjack.ktav"}},
	{"vault check", "ssjack vault check FILE", "Authenticate and validate an encrypted database or backup.", "Requests the backup's secret, validates every record, and makes no changes or network connections. This is not a password-only recovery operation.", []string{"ssjack vault check backups/home.ssjack.ktav"}},
	{"vault restore", "ssjack [--vault FILE] vault restore FILE", "Verify a backup and restore it with a recoverable previous copy.", "Requests backup and current secrets as needed, saves encrypted recovery snapshots, and requires explicit confirmation. Rejects revision conflicts. Source backups and the last working copy are never deleted to make replacement succeed.", []string{"ssjack vault restore backups/home.ssjack.ktav"}},
	{"--licenses", "ssjack --licenses", "Print the project license choices and third-party notices.", "Works without opening the vault or prompting for a secret. Project-owned code is MIT OR Apache-2.0; third-party components retain their own terms. Notices are embedded in the executable for redistribution.", []string{"ssjack --licenses"}},
	{"--version", "ssjack --version", "Print build version, commit, and platform without unlocking secrets.", "Development builds identify themselves as dev/unknown unless CI embeds an exact commit. This does not change vault formats or dependency versions.", []string{"ssjack --version"}},
	{"--generate-key", "ssjack --generate-key FILE", "Derive an Ed25519 key from hidden manual input and fresh parameters.", "Confirms the secret, writes a new ssjack container and FILE.pub, and never overwrites either. Same secret with different public parameters gives a different key; retain the container. Uses four Argon2id operations and 1000 data layers.", []string{"ssjack --generate-key .ssh/derived.ssjack.ktav"}},
	{"--protect-key", "ssjack --protect-key FILE [--key-output NEW_FILE]", "Import a private-key file into a new ssjack encrypted container.", "Supports standard OpenSSH/PEM and ssjack sources. Requests source authorization when encrypted and confirms the new secret. Source files and credential records remain unchanged.", []string{"ssjack --protect-key existing-key --key-output .ssh/protected.ssjack.ktav"}},
	{"mcp", "ssjack mcp", "Run the internal authenticated MCP stdio bridge.", "Started by the selected harness, not a standalone way to unlock credentials. Requires the keeper's memory-only single-use environment capability and pinned TLS parameters and accepts no credential or password arguments.", []string{"ssjack run claude -c"}},
	{"install-hooks", "ssjack install-hooks", "Install legacy display hooks for compatibility only.", "Not required for normal startup: the UI plugin is installed automatically. Do not combine legacy display notices with the normal card workflow.", []string{"ssjack install-hooks"}},
	{"hook", "ssjack hook pre|post|failure", "Handle one legacy hook event from stdin.", "Internal compatibility endpoint for installed legacy display hooks; it does not execute remote commands or unlock SSH keys.", []string{"ssjack hook pre < hook-event.json"}},
	{"help", "ssjack help [COMMAND [SUBCOMMAND]]", "Show command descriptions, safety notes, and examples.", "Help never opens the database or asks for a secret. For harness help, keep --help after the harness name in run.", []string{"ssjack help", "ssjack help vault restore", "ssjack help key export"}},
}

func findHelp(name string) *commandHelp {
	for i := range commands {
		if commands[i].Name == name {
			return &commands[i]
		}
	}
	return nil
}

func PrintRootHelp(w io.Writer) {
	fmt.Fprint(w, "Usage: ssjack [options] COMMAND [arguments...] | ssjack [--vault FILE] --interactive\n\nEncrypted server/account directory, owner menu, native SSH, mcp-jack keys and secrets for agents.\n")
	table := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "Commands:")
	for _, entry := range commands {
		if !strings.Contains(entry.Name, " ") && !strings.HasPrefix(entry.Name, "--") && entry.Name != "hook" && entry.Name != "install-hooks" {
			fmt.Fprintf(table, "  %s\t%s\n", entry.Name, entry.Summary)
		}
	}
	table.Flush()
	fmt.Fprintln(w, "\nOptions:\n  --interactive             Open the Bubble Tea connection picker and owner editor (terminal required); Enter on a connection starts human SSH\n  --server NAME             Named server (exclusive with -p/--profile)\n  --account NAME            Named SSH account on --server\n  --vault FILE              Encrypted database (default .ssh/credentials.ssjack.ktav)\n  --vault-password VALUE    Existing vault password (argv disclosure risk); alternatively SSJACK_VAULT_PASSWORD\n  --no-output-filter        Disable only MCP known-literal masking for one trusted-terminal full-mode run\n  --no-ssh                  Launch a harness with remote MCP connections only, without an SSH account\n  --allow-credential-import Let the harness add mcp-jack keys, SSH accounts and secrets from files\n  --mode full|declarative    Full remote/app surface or partial declarative descriptors\n  --enrollment-metadata FILE Absolute non-authorizing descriptor; --mode declarative only\n  --policy-snapshot FILE    Absolute deny-only policy; requires enrollment metadata\n  --enrollment-identity FILE Absolute identity subset; requires metadata and policy\n  --bootstrap-timeout TIME  Initial agent MCP attachment deadline (default 2m; maximum 10m)\n  --app DIR                 Register an application directory holding ssjack-app.json for app_* MCP tools (repeatable; full mode)\n  --app-route incus:C:U     Fixed Incus route (container C, guest user U) through the selected SSH host for registered applications\n  --app-route-for APP=incus:C:U\n                            Owner-supplied per-app route override for this invocation only (repeat for different apps)\n  --transfer-root [NAME=]DIR Register a local transfer root for remote_upload/remote_download (repeatable; full mode)\n  --transfer-max-bytes N    Maximum total bytes per transfer (default 2 GiB)\n  --transfer-max-entries N  Maximum entries per transfer (default 100000)\n  --confirm-elicitation     Ask a form-capable MCP client for one confirmation dialog before overwrite transfers and non-observational app_exec (full mode; default off)\n  -p, --profile NAME        Encrypted profile (default main)\n  --version                 Print build identity\n  --licenses                Print licenses and third-party notices\n  --generate-key FILE       Create a secret-derived Ed25519 key container\n  --protect-key FILE        Protect a key without changing its source\n  --key-output FILE         Output for --protect-key\n  --help                    Show this help")
	fmt.Fprintln(w, "\nApplication discovery (default): checks the working folder and immediate subfolders for candidate descriptors; candidates require owner approval and are never enabled automatically.\n\nOwner menu: connections, manual server/account/password forms, scoped secrets, exports, imports with preview/IMPORT confirmation, and explicit pending recovery. Use 'ssjack help --interactive' for boundaries.\n\nExamples:\n  ssjack --interactive\n  ssjack --server production --account operator ssh\n  ssjack ssh\n  ssjack run claude -c\n  ssjack add\n  ssjack vault backup backups/home.ssjack.ktav\n  ssjack help key export\n\nUse 'ssjack help COMMAND' for arguments, safety notes, and examples.")
}

func printCommandHelp(w io.Writer, entry *commandHelp) {
	fmt.Fprintf(w, "Usage: %s\n\n%s\n\n%s\n", entry.Usage, entry.Summary, entry.Details)
	for _, child := range commands {
		if strings.HasPrefix(child.Name, entry.Name+" ") {
			fmt.Fprintf(w, "\n  %-22s %s", child.Name, child.Summary)
		}
	}
	fmt.Fprintln(w, "\n\nExamples:")
	for _, example := range entry.Examples {
		fmt.Fprintln(w, "  "+example)
	}
}

func Handle(args []string, w io.Writer) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	if args[0] == "help" {
		if len(args) == 1 {
			PrintRootHelp(w)
			return true, nil
		}
		entry := findHelp(strings.Join(args[1:], " "))
		if entry == nil {
			return true, errors.New("unknown help topic; use ssjack help")
		}
		printCommandHelp(w, entry)
		return true, nil
	}
	if args[len(args)-1] != "--help" && args[len(args)-1] != "-h" {
		return false, nil
	}
	if args[0] == "run" && len(args) > 2 {
		return false, nil
	}
	for size := len(args) - 1; size > 0; size-- {
		if entry := findHelp(strings.Join(args[:size], " ")); entry != nil {
			printCommandHelp(w, entry)
			return true, nil
		}
	}
	return false, nil
}
