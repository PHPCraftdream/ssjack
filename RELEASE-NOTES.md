The first public release of ssjack: an SSH client and credential manager that lets coding agents work with your servers without seeing keys, passwords or secret values.

**Experimental, security-sensitive software.** The combination of standard encryption algorithms has had no independent audit. Read [SECURITY.md](https://github.com/PHPCraftdream/ssjack/blob/main/SECURITY.md) before you trust it with production credentials.

## What it does

- **One encrypted database** for SSH keys and passwords, mcp-jack keys, other MCP credentials and secrets. Nothing is kept outside it.
- **Access you choose.** When an agent starts, you mark the SSH accounts, MCP connections and secrets it may use. The choice is remembered.
- **Secrets the agent never sees.** It writes `{{KEY}}` in an SSH command or an mcp-jack call; the value is inserted just before sending.
- **Remote MCP servers through [mcp-jack](https://github.com/PHPCraftdream/mcp-jack)**, with signed and end-to-end encrypted requests. A server on another computer needs only `http`, without a certificate or a tunnel.
- **For you:** a terminal menu, SSH sessions, key rotation, encrypted export and import, backups.

## Connect to an mcp-jack server

```sh
ssjack vault init --no-ssh
ssjack jack import --server pc --account agent --create --key-file agent.credential
ssjack run claude
```

More in [the README](https://github.com/PHPCraftdream/ssjack#remote-mcp-servers-through-mcp-jack).

## Install

Linux and macOS:

```sh
curl -fsSLO https://github.com/PHPCraftdream/ssjack/releases/latest/download/install.sh
less install.sh    # read it before you run it
sh install.sh
```

Windows, in PowerShell:

```powershell
Invoke-WebRequest -UseBasicParsing https://github.com/PHPCraftdream/ssjack/releases/latest/download/install.ps1 -OutFile install.ps1
Get-Content .\install.ps1    # read it before you run it
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

**Open a new terminal**: the one you installed from does not know the new command yet. On Linux and macOS, if the installer says that a directory is missing from PATH, add it first, for example with `export PATH="$HOME/.local/bin:$PATH"` in your shell profile. `ssjack --version` shows whether it works.

Then create a database in your project folder. You need a login that exists on the server and the server's public key, checked in a way you trust:

```sh
mkdir .ssh    # if there is none yet
ssjack vault init --generate-key
ssjack --interactive
```

## Good to know

- Binaries for Windows, Linux and macOS, each for amd64 and arm64. They are not signed with an Apple or Microsoft certificate.
- `SHA256SUMS` has the SHA-256 of every binary and of both installers. An installer checks the binary it downloads, not itself and not the attestation. Every file, `SHA256SUMS` included, also has a GitHub build attestation: [how to verify it](https://github.com/PHPCraftdream/ssjack/blob/main/docs/INSTALL.md#verifying-a-downloaded-release).
- The output of SSH commands is shown to the agent as it is. A command that prints a secret in another form shows it.
- If you lose the database password, nobody can recover the contents.
