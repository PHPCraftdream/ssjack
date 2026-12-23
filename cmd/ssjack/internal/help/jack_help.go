package help

func init() {
	connection := "The address is either --url URL for a direct connection (https to any host with a certificate this computer trusts, or http to a literal loopback address), or --ssh-server NAME --ssh-account NAME --port N to use an SSH account for agents as a tunnel to the server's loopback port. --audience TEXT and --server-public FILE (the public file of the server key; get it over a trusted channel) are needed for both. --create adds a missing remote MCP server and account entry. --replace changes the stored key and keeps every connection option you do not give."
	common := "Asks for the database password in the terminal; --vault-password and SSJACK_VAULT_PASSWORD work as for other commands. Every request is signed; answers must be signed by the pinned server. --server and --account select the remote MCP account that holds the key. Results are one line of public JSON. The model and the MCP bridge cannot use these commands."
	commands = append(commands,
		commandHelp{"jack", "ssjack [--vault FILE] jack COMMAND --server NAME --account NAME [OPTIONS]", "Manage keys, users and invites of remote mcp-jack servers.",
			common + " Store a key: enroll, import, keygen. Use it: public, whoami, key-rotate, tools, call. Administrator keys only, if the server allows remote administration: user-list, user-get, user-create, user-set-admin, user-revoke, invite-create, invite-list, invite-list-used, invite-revoke. An unclear result is reported as unknown and never repeated automatically.",
			[]string{"ssjack help jack enroll", "ssjack jack whoami --server pc --account root"}},
		commandHelp{"jack enroll", "ssjack jack enroll --invite-file FILE --admin true|false CONNECTION [--create | --replace]", "Create a key and register it with an invite.",
			"The key is created here and only its public part leaves this computer; the invite code is not sent either. The account name becomes the user name on the server. --admin states what the invite grants; another result is refused. " + connection,
			[]string{"ssjack jack enroll --server pc --account root --create --invite-file invite --admin true --url https://pc.example/mcp --audience process-compose --server-public server.public.json", "ssjack jack enroll --server pc --account root --create --invite-file invite --admin true --ssh-server box --ssh-account deploy --port 3000 --audience process-compose --server-public server.public.json"}},
		commandHelp{"jack import", "ssjack jack import --key-file FILE CONNECTION [--create | --replace] [--no-check]", "Store an existing user key.",
			"Accepts a raw 32-byte seed, a private key envelope or a client credential. A credential already contains the address, the audience and the server key. Without SSH options its address is used directly; with them it must be issued for http://127.0.0.1:PORT/mcp. The server must accept the key before it is saved; --no-check skips that request. The key file is unencrypted and is not deleted. " + connection,
			[]string{"ssjack jack import --server pc --account agent --create --key-file agent.credential", "ssjack jack import --server pc --account agent --create --key-file agent.credential --ssh-server box --ssh-account deploy"}},
		commandHelp{"jack keygen", "ssjack jack keygen --public-file FILE CONNECTION [--create | --replace]", "Create a key for a registration without an invite.",
			"Writes the public file for the server's administrator (jack user-create or jack user-import) and stores the key. Sends nothing. " + connection,
			[]string{"ssjack jack keygen --server pc --account agent --create --public-file agent.public.json --ssh-server box --ssh-account deploy --port 3000 --audience process-compose --server-public server.public.json"}},
		commandHelp{"jack public", "ssjack jack public --public-file FILE", "Write the public file of the stored key.", common, []string{"ssjack jack public --server pc --account agent --public-file agent.public.json"}},
		commandHelp{"jack whoami", "ssjack jack whoami", "Show the user the server knows this key as.", common, []string{"ssjack jack whoami --server pc --account root"}},
		commandHelp{"jack key-rotate", "ssjack jack key-rotate", "Replace the key on the server and in the database.",
			"The old key stops working at once; running sessions that use it must be restarted. If the answer is lost, both keys are tried and the one the server knows is kept. " + common, []string{"ssjack jack key-rotate --server pc --account root"}},
		commandHelp{"jack tools", "ssjack jack tools", "List the tools of the application behind the server.",
			"Prints a JSON array with the name, the description and the input schema of every tool this key can use. The jack.* tools are left out. " + common, []string{"ssjack jack tools --server pc --account agent"}},
		commandHelp{"jack call", "ssjack jack call --tool NAME [--args JSON | --args-file FILE]", "Call one tool of the application behind the server.",
			"The arguments are one JSON object; without them it is empty. Other programs on this computer can see --args, so put secret values into a file or write {{KEY}} for a global secret of the database: its value is inserted just before sending and masked in the answer. The tool runs once and its MCP result is printed; a text that is JSON is printed as JSON. The exit code is 1 when the tool reports an error. The answer is not masked: it may contain anything the application returns. jack.* tools are refused, they have their own commands. " + common,
			[]string{"ssjack jack call --server pc --account agent --tool pc_status", "ssjack jack call --server pc --account agent --tool pc_process_restart --args-file restart.json"}},
		commandHelp{"jack user-list", "ssjack jack user-list | user-get --kid KID", "Show the users of the server.", common, []string{"ssjack jack user-list --server pc --account root"}},
		commandHelp{"jack user-create", "ssjack jack user-create --public FILE --name NAME --admin true|false [--not-before TIME] [--not-after TIME]", "Register a public key.", "TIME is in Unix seconds. " + common,
			[]string{"ssjack jack user-create --server pc --account root --public agent.public.json --name agent --admin false"}},
		commandHelp{"jack user-revoke", "ssjack jack user-revoke --kid KID | user-set-admin --kid KID --admin true|false", "Revoke a user or change its administrator right.", "The key of the selected account cannot revoke itself. " + common,
			[]string{"ssjack jack user-revoke --server pc --account root --kid KID"}},
		commandHelp{"jack invite-create", "ssjack jack invite-create --invite-file FILE --admin true|false [--ttl-seconds N] [--key-ttl-seconds N]", "Create an invite.", "The code is written only to the new private file, never to the terminal. " + common,
			[]string{"ssjack jack invite-create --server pc --account root --invite-file agent.invite --admin false"}},
		commandHelp{"jack invite-list", "ssjack jack invite-list | invite-list-used | invite-revoke --invite-id ID", "Show or revoke invites.", common, []string{"ssjack jack invite-list --server pc --account root"}},
	)
}
