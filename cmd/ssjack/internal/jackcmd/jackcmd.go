package jackcmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/PHPCraftdream/mcp-jack/client"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/startup"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/terminal"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownercontrol"
	"github.com/PHPCraftdream/ssjack/internal/ownerjack"
	"github.com/PHPCraftdream/ssjack/internal/ownertui"
	"github.com/PHPCraftdream/ssjack/internal/secretfill"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

// owner is the part of ownercontrol.Control the commands use.
type owner interface {
	Backend() ownertui.Backend
	JackProvider(revision uint64) ownerjack.SSHProvider
	JackSignerAt(ctx context.Context, revision uint64, accountID string) (*mcpdirectory.JackSigner, error)
	ExportCredentialAt(ctx context.Context, revision uint64, selected vault.CredentialID) (vault.ExportedCredential, error)
}

// Owner is an open owner database.
type Owner = owner

// State reads one saved revision of the owner's metadata.
func State(ctx context.Context, o Owner) (vault.DirectoryMetadata, uint64, error) {
	state, err := (&session{ctx: ctx, owner: o}).read()
	return state.DirectoryMetadata, state.revision, err
}

// Import stores an existing key, like "jack import". Empty options are left
// out. Without replace the account must be new. A key that goes through SSH is
// only checked with the server if checkTunnel allows the use of that account.
func Import(ctx context.Context, o Owner, server, account string, options map[string]string, replace, checkTunnel bool) (kid string, checked bool, err error) {
	args := []string{"import", "--create"}
	if replace {
		args[1] = "--replace"
	}
	for name, value := range options {
		if value != "" {
			args = append(args, "--"+name, value)
		}
	}
	r, err := parse(args, server, account)
	if err != nil {
		return "", false, errors.New("the names or options are invalid")
	}
	if checked = checkTunnel || !r.has("ssh-server"); !checked {
		r.values["no-check"] = "true"
	}
	var out bytes.Buffer
	s := &session{ctx: ctx, owner: o, request: r, out: &out, notes: io.Discard}
	if !replace {
		state, err := s.read()
		if err != nil {
			return "", false, err
		}
		if _, err := state.account(server, account); err == nil {
			return "", false, errors.New("this account exists already")
		}
	}
	if err := s.store(); err != nil {
		return "", false, err
	}
	var result struct {
		KID string `json:"kid"`
	}
	err = json.Unmarshal(out.Bytes(), &result)
	return result.KID, checked, err
}

// SetEncryption changes the encryption mode of a stored key, like "jack
// encryption"; the server must accept it.
func SetEncryption(ctx context.Context, o Owner, server, account, mode string) error {
	r, err := parse([]string{"encryption", "--mode", mode}, server, account)
	if err != nil {
		return errors.New("the encryption mode must be off, optional or required")
	}
	return (&session{ctx: ctx, owner: o, request: r, out: io.Discard, notes: io.Discard}).run()
}

// Run executes one command. It asks for the database password; results are
// public data on stdout.
func Run(ctx context.Context, flags *flag.FlagSet, path, server, account string, args []string) (int, error) {
	invalid := false
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "vault", "server", "account", "vault-password":
		default:
			invalid = true
		}
	})
	if invalid {
		return 1, ErrArguments
	}
	r, err := parse(args, server, account)
	if err != nil {
		return 1, err
	}
	password, err := startup.ReadVaultPassword(ctx, "Vault secret: ", terminal.Secret)
	if err != nil {
		return 1, err
	}
	control, err := ownercontrol.Open(ctx, path, password)
	clear(password)
	if err != nil {
		return 1, ownercontrol.ErrControl
	}
	defer control.Detach()
	s := &session{ctx: ctx, owner: control, request: r, out: os.Stdout, notes: os.Stderr}
	err = s.run()
	closeCtx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if closeErr := control.Close(closeCtx); closeErr != nil && err == nil {
		err = errors.New("the database did not close cleanly")
	}
	if err != nil {
		return 1, err
	}
	return 0, nil
}

type session struct {
	ctx   context.Context
	owner owner
	request
	out, notes io.Writer
	// Entries that --create added in this call.
	createdServer  string
	createdAccount mcpdirectory.AccountMetadata
}

func (s *session) run() error {
	switch s.command {
	case "enroll", "import", "keygen":
		return s.store()
	case "public":
		return s.public()
	case "key-rotate":
		return s.rotate()
	case "encryption":
		return s.encryption()
	case "tools", "call":
		return s.application()
	}
	return s.remote()
}

// connect opens the stored binding of the selected account.
func (s *session) connect() (*ownerjack.Remote, *mcpdirectory.JackSigner, error) {
	signer, revision, err := s.signer()
	if err != nil {
		return nil, nil, err
	}
	remote, err := ownerjack.Connect(s.ctx, s.owner.JackProvider(revision), signer.Binding(), signer)
	if err != nil {
		signer.Close()
		return nil, nil, err
	}
	return remote, signer, nil
}

func (s *session) signer() (*mcpdirectory.JackSigner, uint64, error) {
	state, err := s.read()
	if err != nil {
		return nil, 0, err
	}
	account, err := state.account(s.server, s.account)
	if err != nil {
		return nil, 0, err
	}
	if _, bound := state.binding(account.ID); !bound {
		return nil, 0, errors.New("this account has no mcp-jack key; use jack enroll, import or keygen")
	}
	signer, err := s.owner.JackSignerAt(s.ctx, state.revision, account.ID)
	if err != nil {
		return nil, 0, errors.New("the stored mcp-jack key cannot be used now; the database changed or is busy")
	}
	return signer, state.revision, nil
}

func (s *session) public() error {
	signer, _, err := s.signer()
	if err != nil {
		return err
	}
	defer signer.Close()
	file, err := createFile("public-file", s.values["public-file"])
	if err != nil {
		return err
	}
	defer file.close()
	envelope, err := publicEnvelope(signer)
	if err != nil {
		return err
	}
	if err := file.finish(envelope); err != nil {
		return errors.New("--public-file: writing failed")
	}
	return s.print(map[string]any{"kid": signer.KID()})
}

// remote runs the commands that only ask or change the server.
func (s *session) remote() error {
	var file *newFile
	var publicKey string
	var err error
	switch s.command {
	case "invite-create":
		if file, err = createFile("invite-file", s.values["invite-file"]); err != nil {
			return err
		}
		defer file.close()
	case "user-create":
		if publicKey, err = userPublic(s.values["public"]); err != nil {
			return err
		}
	}
	server, signer, err := s.connect()
	if err != nil {
		return err
	}
	defer signer.Close()
	defer server.Close()
	if s.command == "user-revoke" && s.values["kid"] == signer.KID() {
		return errors.New("this is the key of the selected account; revoke it with another administrator key")
	}
	admin := s.flag("admin")
	var result any
	switch s.command {
	case "whoami":
		result, err = server.WhoAmI(s.ctx)
	case "user-list":
		result, err = server.AdminUserList(s.ctx)
	case "user-get":
		result, err = server.AdminUserGet(s.ctx, s.values["kid"])
	case "user-create":
		result, err = server.AdminUserCreate(s.ctx, client.UserCreateParams{Name: s.values["name"], PublicKey: publicKey, Admin: &admin,
			NotBefore: s.optional("not-before"), NotAfter: s.optional("not-after")})
	case "user-set-admin":
		result, err = server.AdminUserSetAdmin(s.ctx, s.values["kid"], admin)
	case "user-revoke":
		result, err = server.AdminUserRevoke(s.ctx, s.values["kid"])
	case "invite-create":
		var invite client.InviteCreateResult
		invite, err = server.AdminInviteCreate(s.ctx, client.InviteCreateParams{Admin: &admin,
			TTLSeconds: s.optional("ttl-seconds"), KeyTTLSeconds: s.optional("key-ttl-seconds")})
		if err == nil {
			if file.finish([]byte(invite.Code)) != nil {
				return fmt.Errorf("--invite-file: writing failed; revoke the invite %s", printable(invite.InviteID))
			}
			result = map[string]any{"invite_id": invite.InviteID, "expires_at": invite.ExpiresAt}
		}
	case "invite-list":
		result, err = server.AdminInviteList(s.ctx)
	case "invite-list-used":
		result, err = server.AdminUsedInviteList(s.ctx)
	case "invite-revoke":
		result, err = server.AdminInviteRevoke(s.ctx, s.values["invite-id"])
	default:
		return ErrArguments
	}
	if err != nil {
		return server.Explain(err)
	}
	return s.print(result)
}

// application lists or calls the tools of the application behind the server.
func (s *session) application() error {
	arguments := json.RawMessage("{}")
	if s.command == "call" {
		option := "args"
		if value := s.values["args"]; value != "" {
			arguments = json.RawMessage(value)
		} else if s.has("args-file") {
			option = "args-file"
			data, err := readFile(option, s.values[option])
			if err != nil {
				return err
			}
			arguments = data
		}
		var object map[string]json.RawMessage
		if json.Unmarshal(arguments, &object) != nil || object == nil {
			return fmt.Errorf("--%s: want one JSON object", option)
		}
	}
	arguments, inserted, err := s.fill(arguments)
	if err != nil {
		return err
	}
	defer inserted.Close()
	server, signer, err := s.connect()
	if err != nil {
		return err
	}
	defer signer.Close()
	defer server.Close()
	if s.command == "tools" {
		tools, err := server.ApplicationTools(s.ctx)
		if err != nil {
			return replyError(err)
		}
		return s.print(tools)
	}
	result, err := server.RunTool(s.ctx, s.values["tool"], arguments)
	if err != nil {
		text, maskErr := inserted.Mask(replyError(err).Error())
		if maskErr != nil || !inserted.Used() {
			return replyError(err)
		}
		return errors.New(text.(string))
	}
	result, failed, err := readable(result)
	if err != nil {
		return err
	}
	var shown any = result
	if inserted.Used() {
		if shown, err = decode(result); err == nil {
			shown, err = inserted.Mask(shown)
		}
		if err != nil {
			return errors.New("the tool ran, but its answer cannot be shown safely")
		}
	}
	if err := s.print(shown); err != nil {
		return err
	}
	if failed {
		return errors.New("the tool reported an error")
	}
	return nil
}

// fill puts the values of global secrets in the place of {{KEY}}, as the
// bridge does for a model. Arguments without a known key stay unchanged.
func (s *session) fill(arguments json.RawMessage) (json.RawMessage, *secretfill.Filler, error) {
	values := map[string][]byte{}
	filler := secretfill.New(values)
	if !bytes.Contains(arguments, []byte("{")) || s.command != "call" {
		return arguments, filler, nil
	}
	object, err := decode(arguments)
	if err != nil {
		return nil, nil, err
	}
	plain, err := json.Marshal(object)
	if err != nil {
		return nil, nil, err
	}
	state, err := s.read()
	if err != nil {
		return nil, nil, err
	}
	for id, secret := range state.Secrets {
		if secret.ServerID != "" || secret.Ref != "" || !bytes.Contains(plain, []byte("{{"+secret.Name+"}}")) {
			continue
		}
		exported, err := s.owner.ExportCredentialAt(s.ctx, state.revision, vault.CredentialID{Kind: "secret", ID: id})
		if err != nil {
			filler.Close()
			return nil, nil, errors.New("a secret cannot be read now; the database changed or is busy")
		}
		values[secret.Name] = exported.Value
	}
	object = filler.JSON(object)
	if !filler.Used() {
		return arguments, filler, nil
	}
	data, err := json.Marshal(object)
	return data, filler, err
}

func decode(data []byte) (any, error) {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	err := decoder.Decode(&value)
	return value, err
}

func replyError(err error) error {
	var reply ownerjack.ReplyError
	if !errors.As(err, &reply) || reply.Message == "" {
		return err
	}
	message := reply.Message
	if len(message) > 1000 {
		message = message[:1000]
	}
	return fmt.Errorf("%w: %s", err, printable(message))
}

// readable replaces a text that is itself a JSON object or array with that
// JSON, so the answer does not have to be decoded twice.
func readable(result json.RawMessage) (json.RawMessage, bool, error) {
	invalid := errors.New("the server's answer is not a valid tool result")
	var fields map[string]json.RawMessage
	var content []map[string]json.RawMessage
	if json.Unmarshal(result, &fields) != nil || fields == nil || len(fields["content"]) != 0 && json.Unmarshal(fields["content"], &content) != nil {
		return nil, false, invalid
	}
	for _, item := range content {
		var text string
		if json.Unmarshal(item["text"], &text) == nil && strings.IndexAny(strings.TrimSpace(text), "{[") == 0 && json.Valid([]byte(text)) {
			item["text"] = json.RawMessage(text)
		}
	}
	if content != nil {
		data, err := json.Marshal(content)
		if err != nil {
			return nil, false, invalid
		}
		fields["content"] = data
	}
	data, err := json.Marshal(fields)
	return data, string(fields["isError"]) == "true", err
}

func (s *session) print(value any) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(s.out, printable(string(data)))
	return err
}

// printable escapes everything a terminal could interpret; inside JSON the
// result stays valid JSON.
func printable(text string) string {
	var out strings.Builder
	for _, c := range text {
		if c >= 0x20 && c < 0x7f {
			out.WriteRune(c)
			continue
		}
		for _, unit := range utf16.Encode([]rune{c}) {
			fmt.Fprintf(&out, `\u%04x`, unit)
		}
	}
	return out.String()
}
