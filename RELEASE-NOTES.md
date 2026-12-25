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
sh install.sh
```

Windows, in PowerShell:

```powershell
Invoke-WebRequest -UseBasicParsing https://github.com/PHPCraftdream/ssjack/releases/latest/download/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

Then create a database in your project folder:

```sh
mkdir .ssh
ssjack vault init --generate-key
ssjack --interactive
```

## Good to know

- Binaries for Windows, Linux and macOS, each for amd64 and arm64. They are not signed with an Apple or Microsoft certificate.
- Every file has a SHA-256 in `SHA256SUMS`, which the installers check, and a GitHub build attestation: [how to verify it](https://github.com/PHPCraftdream/ssjack/blob/main/docs/INSTALL.md#verifying-a-downloaded-release).
- The output of SSH commands is shown to the agent as it is. A command that prints a secret in another form shows it.
- If you lose the database password, nobody can recover the contents.
