// Package credentialimport holds the operations by which a model may add
// credentials to the owner database. It names files; the keeper reads them.
package credentialimport

const (
	OpJack   = "credential_import_jack"
	OpSSH    = "credential_import_ssh"
	OpSecret = "credential_import_secret"
	// OpKeys lists the keys that may stand for a value; it is always allowed.
	OpKeys = "secret_keys"
)

type JackInput struct {
	Server           string `json:"server" jsonschema:"name of the remote MCP server entry; it is added when missing"`
	Account          string `json:"account" jsonschema:"name of the new account entry; an existing one is refused"`
	KeyFile          string `json:"key_file" jsonschema:"file with a client credential, a private key envelope or a raw 32-byte seed"`
	URL              string `json:"url,omitempty" jsonschema:"address of the server for a direct connection; a client credential already contains it"`
	SSHServer        string `json:"ssh_server,omitempty" jsonschema:"stored SSH server to use as a tunnel instead of a direct connection"`
	SSHAccount       string `json:"ssh_account,omitempty" jsonschema:"account of ssh_server"`
	Port             int    `json:"port,omitempty" jsonschema:"loopback port of the server behind ssh_server; a client credential already contains it"`
	Audience         string `json:"audience,omitempty" jsonschema:"audience of the server; a client credential already contains it"`
	ServerPublicFile string `json:"server_public_file,omitempty" jsonschema:"public file of the server key; a client credential already contains it"`
	Encryption       string `json:"encryption,omitempty" jsonschema:"off, optional or required: end-to-end encryption of calls and answers; leave it out for the default, which is required for http to another computer and otherwise optional"`
}

type SSHInput struct {
	Server         string `json:"server" jsonschema:"name of the SSH server entry; it is added when missing"`
	Account        string `json:"account" jsonschema:"name of the new account entry; an existing one is refused"`
	Login          string `json:"login" jsonschema:"SSH user name"`
	Address        string `json:"address,omitempty" jsonschema:"host:port of a new server; leave it out for a stored server"`
	HostKey        string `json:"host_key,omitempty" jsonschema:"public host key line of a new server, such as ssh-ed25519 AAAA...; it must come from a trusted source, not from the network"`
	KeyFile        string `json:"key_file,omitempty" jsonschema:"private key file (OpenSSH, PEM or ssjack); either this or password_file"`
	PassphraseFile string `json:"passphrase_file,omitempty" jsonschema:"file with the passphrase of key_file"`
	PasswordFile   string `json:"password_file,omitempty" jsonschema:"file with the SSH password"`
}

type SecretInput struct {
	Name   string `json:"name" jsonschema:"name of the new secret; an existing one is refused"`
	File   string `json:"file" jsonschema:"text file with the value; one line break at the end is not part of the value"`
	Server string `json:"server,omitempty" jsonschema:"SSH server entry the secret belongs to; without it the secret is global"`
}

// Key is the name of a stored secret, never its value.
type Key struct {
	Name  string `json:"name"`
	Scope string `json:"scope"` // "global" or the SSH server
}

type KeysOutput struct {
	Keys []Key `json:"keys"`
}

// Output is public: names, key ids and fingerprints.
type Output struct {
	Stored string `json:"stored"`
	Detail string `json:"detail,omitempty"`
}
