package help

func init() {
	selectors := "Names: ssh, jack and mcp take --server NAME --account NAME; secret takes --name NAME and is global unless --server NAME (an SSH server) is given. "
	common := "Asks for the database password in the terminal; --vault-password and SSJACK_VAULT_PASSWORD work as for other commands. Works next to a running session. Credential values are never accepted as options and never printed."
	commands = append(commands,
		commandHelp{"cred", "ssjack [--vault FILE] cred list | set|import|export|delete KIND [OPTIONS]", "List, set, import, export and delete every credential of the database.",
			"KIND is ssh (key or password of an SSH account), jack (key of a remote mcp-jack server), secret (a name and a value for {{NAME}}) or mcp (password or token of another remote MCP server). " + selectors + "The owner menu has the same actions. " + common,
			[]string{"ssjack cred list", "ssjack cred set secret --name DB_PASSWORD", "ssjack help cred import"}},
		commandHelp{"cred list", "ssjack cred list", "Show all credentials without their values.", common, []string{"ssjack cred list"}},
		commandHelp{"cred set", "ssjack cred set ssh|secret|mcp NAMES [OPTIONS] [--replace]", "Type a password, a token or a secret value at a hidden prompt.",
			selectors + "ssh: --login USER --address HOST:PORT --host-key-file FILE [--usage human|agent|both]. mcp: --url URL --auth TYPE [--login USER]. --replace changes an existing credential; without it only a new one is accepted. A new mcp-jack key is made with ssjack jack enroll or ssjack jack keygen. " + common,
			[]string{"ssjack cred set secret --name DB_PASSWORD", "ssjack cred set ssh --server box --account deploy --login deploy --address box.example:22 --host-key-file box.pub", "ssjack cred set secret --name DB_PASSWORD --replace"}},
		commandHelp{"cred import", "ssjack cred import ssh|jack|secret|mcp NAMES FILE-OPTION [OPTIONS] [--replace]", "Store a credential from a file.",
			selectors + "ssh: --key-file FILE [--passphrase-file FILE] or --password-file FILE, and the options of cred set. jack: --key-file FILE; a client credential needs nothing else, for the other forms see ssjack help jack import; the server must accept the key before it is saved. secret, mcp: --file FILE; one line break at the end is not part of the value. The source file stays on disk. " + common,
			[]string{"ssjack cred import secret --name DB_PASSWORD --file password.txt", "ssjack cred import jack --server pc --account agent --key-file agent.credential", "ssjack cred import ssh --server box --account deploy --login deploy --address box.example:22 --host-key-file box.pub --key-file id_ed25519"}},
		commandHelp{"cred export", "ssjack cred export ssh|jack|secret|mcp NAMES --to NEW_FILE [--plaintext]", "Write one credential to a new private file.",
			selectors + "An SSH key is encrypted with a new passphrase. Everything else, and an SSH key with --plaintext, is written unencrypted and needs --plaintext: everybody who can read the file can use the credential. For an encrypted copy of many credentials use ssjack owner export. " + common,
			[]string{"ssjack cred export ssh --server box --account deploy --to deploy.key", "ssjack cred export secret --name DB_PASSWORD --to password.txt --plaintext"}},
		commandHelp{"cred delete", "ssjack cred delete ssh|jack|secret|mcp NAMES [--yes]", "Delete one credential from the database.",
			selectors + "Asks for DELETE unless --yes is given. The remote server is not changed: a key stays accepted there until it is revoked. With the last SSH account of a server the server entry goes too. An SSH account that an mcp-jack key uses as its tunnel, or a server with secrets of its own, is refused. " + common,
			[]string{"ssjack cred delete secret --name DB_PASSWORD", "ssjack cred delete ssh --server box --account deploy --yes"}},
	)
}
