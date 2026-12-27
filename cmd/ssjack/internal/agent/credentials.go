// Package agent owns the CLI agent session credentials: the private runtime
// state (runner, stream, SSH admission, remote MCP launch/bridge/channels),
// the credential loader, the ordered shutdown sequence, and the manager/guard
// construction used by the full-mode session composition.
package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"
	"golang.org/x/term"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/credential"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/sessionchoice"
	"github.com/PHPCraftdream/ssjack/internal/credentialimport"
	"github.com/PHPCraftdream/ssjack/internal/mcpbridge"
	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpgrant"
	"github.com/PHPCraftdream/ssjack/internal/mcpjack"
	"github.com/PHPCraftdream/ssjack/internal/mcpjson"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/ownerservice"
	"github.com/PHPCraftdream/ssjack/internal/ownerssh"
	"github.com/PHPCraftdream/ssjack/internal/remote"
	"github.com/PHPCraftdream/ssjack/internal/secretfill/secretjobs"
	"github.com/PHPCraftdream/ssjack/internal/sshlive"
	"github.com/PHPCraftdream/ssjack/internal/sshtunnel"
	"github.com/PHPCraftdream/ssjack/internal/vault"
	"github.com/PHPCraftdream/ssjack/internal/wire"
)

// OwnerSession is the owner database handle adopted for the session.
type OwnerSession interface {
	Close(context.Context) error
}

// OwnerService is the started owner service lifecycle.
type OwnerService interface {
	Close(context.Context) error
	Done() <-chan struct{}
}

// SignedMintFactory creates an owner-session-routed signed Jack grant.
type SignedMintFactory func(context.Context, mcpgrant.Record, mcpdirectory.JackBinding) (mcpgrant.MintedUpstream, error)

func refuseJackCapture(hasJackBindings bool, mint SignedMintFactory) error {
	if hasJackBindings && mint == nil {
		return errUnsupportedLaunchKind
	}
	return nil
}

// Credentials holds the private per-session agent state. While a bridge
// runtime is active, launch cleanup ownership is exercised through the
// bridge's close callback; mcpLaunch stays set only so the merged output
// guard keeps resolving.
type Credentials struct {
	runner        remote.Runner
	guard         remote.GuardProvider
	stream        remote.StreamRunner
	targets       []string
	owner         OwnerSession
	service       OwnerService
	capture       *mcpgrant.Capture
	signedMint    SignedMintFactory
	mcpBridge     *mcpbridge.Runtime
	mcpLaunch     *mcpgrant.Launch
	mcpLaunchUsed bool
	channels      *mcpchannel.ChannelSet
	live          *liveConnections      // of a directory database
	accounts      map[string]sshAccount // by the name that the session shows

	secretMu sync.Mutex
	secrets  map[string]bool // by id
}

// NewOwnerCredentials returns credentials owning exactly the given owner
// session. Partial-start semantics are preserved: the loader keeps mutating
// the returned value and may return it together with an error; Finish still
// closes everything acquired so far.
func NewOwnerCredentials(owner OwnerSession) *Credentials {
	return &Credentials{owner: owner}
}

// ApplicationApprovals returns owner application approval records from the
// unlocked directory database. Other owner sessions have no approvals.
func (credentials *Credentials) ApplicationApprovals() ([]vault.Approval, error) {
	manager, ok := credentials.owner.(*ownerdb.Manager)
	if !ok {
		return nil, nil
	}
	metadata, err := manager.Metadata()
	if err != nil {
		return nil, err
	}
	return metadata.Approvals, nil
}

// OwnerDatabase returns the open directory database, or nil for a legacy one.
func (credentials *Credentials) OwnerDatabase() *ownerdb.Manager {
	manager, _ := credentials.owner.(*ownerdb.Manager)
	return manager
}

// SetService records the started owner service for the text owner path.
func (credentials *Credentials) SetService(service OwnerService) { credentials.service = service }

// Guard returns the session output guard provider.
func (credentials *Credentials) Guard() remote.GuardProvider {
	return credentials.guard
}

// Targets returns the selected credential targets.
func (credentials *Credentials) Targets() []string {
	return credentials.targets
}

// SecretKeys lists the names of the secrets this session may use.
func (credentials *Credentials) SecretKeys() (credentialimport.KeysOutput, error) {
	database := credentials.OwnerDatabase()
	if database == nil {
		return credentialimport.KeysOutput{}, ownerdb.ErrPending
	}
	var profiles []string
	for _, account := range credentials.accounts {
		profiles = append(profiles, account.profile)
	}
	return database.SecretKeys(profiles, credentials.chosenSecrets())
}

// AllowSecret adds a secret that came into the database through this session.
func (credentials *Credentials) AllowSecret(id string) {
	credentials.secretMu.Lock()
	defer credentials.secretMu.Unlock()
	if credentials.secrets == nil {
		credentials.secrets = map[string]bool{}
	}
	credentials.secrets[id] = true
}

func (credentials *Credentials) chosenSecrets() map[string]bool {
	credentials.secretMu.Lock()
	defer credentials.secretMu.Unlock()
	return maps.Clone(credentials.secrets)
}

// Stream returns the stream runner used by application and transfer managers.
func (credentials *Credentials) Stream() remote.StreamRunner {
	return credentials.stream
}

// BridgeRuntime exposes the active remote MCP bridge runtime for bootstrap
// output preparation.
func (credentials *Credentials) Bridge() *mcpbridge.Runtime {
	return credentials.mcpBridge
}

// withMCPLaunch grants one-shot access to the owned launch.
func (credentials *Credentials) withMCPLaunch(use func(*mcpgrant.Launch) error) error {
	if credentials == nil || use == nil || credentials.mcpLaunch == nil || credentials.mcpLaunchUsed {
		return errors.New("remote MCP launch is unavailable")
	}
	credentials.mcpLaunchUsed = true
	return use(credentials.mcpLaunch)
}

// FixedOutputGuard resolves to the snapshot while the context is live.
func FixedOutputGuard(snapshot *outputguard.Snapshot) remote.GuardProvider {
	return func(ctx context.Context) (*outputguard.Snapshot, error) {
		if snapshot == nil || ctx == nil || ctx.Err() != nil {
			return nil, outputguard.ErrGuard
		}
		return snapshot, nil
	}
}

// NoSSH is the selection of a session without an SSH account. No server or
// profile selector can have this form.
const NoSSH = "@"

var errNoSSH = errors.New("this session has no SSH account")

// sshAccount is one SSH account of the session.
type sshAccount struct {
	profile string
	runner  remote.Runner
	stream  remote.StreamRunner
	direct  bool             // without a proxy: owner edits take effect at once
	live    *sshlive.Runtime // set for direct accounts of a directory database
}

// openSSH prepares the accounts; nothing connects yet.
func (credentials *Credentials) openSSH(v *vault.Vault, accounts []sessionchoice.SSH) error {
	credentials.accounts = make(map[string]sshAccount, len(accounts))
	for _, chosen := range accounts {
		target := v.Targets[chosen.Profile]
		config, err := target.ClientConfig()
		if err != nil {
			return err
		}
		account := sshAccount{profile: chosen.Profile, direct: v.Version == 2 && target.Proxy == nil}
		if account.runner, err = remote.NewCredentialRunner(chosen.Profile, target.Address, config); err != nil {
			return err
		}
		if account.stream, err = remote.NewCredentialStreamRunner(chosen.Profile, target.Address, config); err != nil {
			return err
		}
		credentials.accounts[chosen.Name] = account
		credentials.targets = append(credentials.targets, chosen.Name)
	}
	credentials.runner = func(ctx context.Context, target, command string, stdout, stderr io.Writer) (int, error) {
		account, ok := credentials.accounts[target]
		if !ok {
			return -1, errNoSSH
		}
		return account.runner(ctx, account.profile, command, stdout, stderr)
	}
	credentials.stream = func(ctx context.Context, target, command string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
		account, ok := credentials.accounts[target]
		if !ok {
			return -1, errNoSSH
		}
		return account.stream(ctx, account.profile, command, stdin, stdout, stderr)
	}
	return nil
}

// sshStatus reports one account: an unavailable one, or the one that used the
// newest state of the database.
func (credentials *Credentials) sshStatus() sshlive.Status {
	var result sshlive.Status
	for _, name := range credentials.targets {
		live := credentials.accounts[name].live
		if live == nil {
			continue
		}
		status := live.Status()
		if status.Unavailable {
			return status
		}
		if result.Profile == "" || status.DesiredRevision > result.DesiredRevision {
			result = status
		}
	}
	return result
}

// choose asks the owner what the session may use. Without a terminal the last
// choice holds, but remote MCP connections are never opened unasked. remember
// tells whether the choice has to be saved.
func choose(ctx context.Context, v *vault.Vault, path, name string) (choice sessionchoice.Choice, digest [32]byte, remember bool, err error) {
	options := sessionchoice.Options{NoSSH: name == NoSSH || name == "" && len(v.Targets) == 0}
	if name != "" && name != NoSSH {
		profile, err := credential.ChooseCredential(v, name)
		if err == nil {
			err = v.Targets[profile].RequireUsage("agent")
		}
		if err != nil {
			return choice, digest, false, err
		}
		options.Profile = profile
	}
	offer := sessionchoice.New(v, options)
	choice = offer.Choice()
	if offer.Decide() {
		terminal := term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
		if !terminal && offer.HasMCP() {
			return choice, digest, false, errors.New("remote MCP selection requires a trusted input and output terminal")
		}
		if terminal {
			if digest, err = credential.CredentialCipherDigest(path); err != nil {
				return choice, digest, false, errors.New("the session choice could not verify the saved database")
			}
			if choice, err = ask(ctx, offer); err != nil {
				return choice, digest, false, err
			}
			remember = v.RemoteMCP != nil || !choice.Record.Equal(v.LastSession)
		}
	}
	if len(choice.SSH) == 0 && !options.NoSSH && !offer.Decide() {
		_, _, _, err := credential.SSHCredential(v, name, "agent") // explains why the usual account cannot be used
		return choice, digest, false, cmp.Or(err, errNoSSH)
	}
	fmt.Fprintln(os.Stderr, offer.Summary(choice))
	return choice, digest, remember, nil
}

func ask(ctx context.Context, offer *sessionchoice.Offer) (sessionchoice.Choice, error) {
	model, err := offer.Model()
	if err != nil {
		return sessionchoice.Choice{}, err
	}
	if _, err := tea.NewProgram(model, tea.WithContext(ctx), tea.WithInput(os.Stdin), tea.WithOutput(os.Stdout)).Run(); err != nil {
		return sessionchoice.Choice{}, errors.New("the session choice stopped before confirmation")
	}
	chosen, confirmed := model.Result()
	choice, valid := offer.Apply(chosen)
	if !confirmed || !valid {
		return sessionchoice.Choice{}, errors.New("session choice cancelled; no database changes were made")
	}
	return choice, nil
}

// Load opens the vault credential and assembles the agent session state in
// the original package-main ordering: runner, stream, remote MCP selection
// and capture, owner adoption, launch/bridge preparation, merged output
// guard, live SSH admission, owner service, or the legacy guard fallback.
// Partial-start semantics are preserved: a non-nil credentials value may be
// returned together with an error and Finish still closes everything
// acquired so far.
//
// NoSSH as the name starts a session with remote MCP connections only. An empty
// name means that the owner named no account and chooses in the terminal.
func Load(ctx context.Context, path, name string) (*Credentials, error) {
	if name != "" && name != NoSSH {
		if err := credential.ValidateCredentialSelection(name); err != nil {
			return nil, err
		}
	}
	v, err := credential.OpenVault(ctx, path)
	if err != nil {
		return nil, err
	}
	adopted := false
	defer func() {
		if !adopted {
			v.Close()
		}
	}()
	credentials := &Credentials{guard: FixedOutputGuard(nil)}
	if v.Version != 2 {
		if name == NoSSH {
			return nil, errors.New("a session without SSH needs a directory database")
		}
		_, _, profile, err := credential.SSHCredential(v, name, "agent")
		if err != nil {
			return nil, err
		}
		if err := credentials.openSSH(v, []sessionchoice.SSH{{Name: profile, Profile: profile}}); err != nil {
			return nil, err
		}
		snapshot, _ := v.LegacyOutputGuard(ctx, path)
		credentials.guard = FixedOutputGuard(snapshot)
		return credentials, nil
	}
	choice, originDigest, remember, err := choose(ctx, v, path, name)
	if err != nil {
		return nil, err
	}
	if err := credentials.openSSH(v, choice.SSH); err != nil {
		return nil, err
	}
	credentials.secrets = choice.Secrets
	selected := choice.Context()
	var capture *mcpgrant.Capture
	if len(choice.MCP) != 0 {
		capture, err = v.RemoteMCPCapture(ctx, path, originDigest, selected, choice.MCP)
		if err != nil {
			return nil, errors.New("remote MCP capture could not validate the selected saved state")
		}
	}
	hasRemoteMCP := v.RemoteMCP != nil
	credentials.capture = capture
	owner, err := ownerdb.Adopt(ctx, path, v)
	if err != nil {
		return credentials, err
	}
	credentials.owner, adopted = owner, true
	if capture != nil && capture.HasJackBindings() {
		credentials.signedMint, err = installSignedMint(capture, owner)
		if err != nil {
			return credentials, err
		}
	}
	if err := refuseJackCapture(capture != nil && capture.HasJackBindings(), credentials.signedMint); err != nil {
		return credentials, err
	}
	if remember {
		if remember, err = sessionchoice.Remember(ctx, owner, originDigest, choice, hasRemoteMCP); err != nil {
			return credentials, err
		}
	}
	if remember {
		if err := owner.Flush(ctx); err != nil {
			return credentials, errors.New("the session choice is not saved yet; inspect owner database persistence")
		}
		metadata, databaseStatus, savedDigest, receiptErr := owner.MetadataSnapshot()
		diskDigest, diskErr := credential.CredentialCipherDigest(path)
		var savedPreference []mcpdirectory.Binding
		preferenceExists := !hasRemoteMCP
		if metadata.RemoteMCP.Last != nil && hasRemoteMCP {
			savedPreference, preferenceExists = metadata.RemoteMCP.Last[selected]
		}
		if receiptErr != nil || diskErr != nil || databaseStatus.Err != nil || databaseStatus.Pending || databaseStatus.Revision != 1 || databaseStatus.SavedRevision != 1 || savedDigest == ([32]byte{}) || diskDigest != savedDigest || !preferenceExists || !slices.Equal(savedPreference, choice.MCP) {
			return credentials, errors.New("the saved session choice did not match the expected revision")
		}
		if capture != nil {
			launch, issueErr := capture.Issue(ctx, selected, 0, choice.MCP)
			if issueErr != nil {
				return credentials, errors.New("remote MCP launch preparation failed")
			}
			credentials.mcpLaunch = launch
			launchGuard, guardErr := launch.Guard()
			if guardErr != nil {
				// A failed guard take consumes the launch; leave it on the
				// credentials so finish still closes it.
				return credentials, errors.New("remote MCP launch preparation failed")
			}
			upstreams := launch.Upstreams()
			kinds := launch.Kinds()
			if len(kinds) != len(upstreams) {
				return credentials, errors.New("remote MCP launch preparation failed")
			}
			handles := make([]mcpbridge.UpstreamHandle, 0, len(upstreams))
			for index, upstream := range upstreams {
				mapped, mapErr := mapLaunchUpstream(kinds[index], upstream)
				if mapErr != nil {
					return credentials, errors.New("remote MCP launch preparation failed")
				}
				handles = append(handles, mapped)
			}
			runtime, openErr := mcpbridge.Open(ctx, handles, launchGuard, launch.Close, choice.MCP)
			if openErr != nil {
				// Open is pure validation; the launch stays owned by the
				// credentials and finish closes it.
				return credentials, errors.New("remote MCP launch preparation failed")
			}
			credentials.mcpBridge = runtime
			credentials.mcpLaunchUsed = true // ownership transferred to the bridge
			if runtime.BindSecrets(func(context.Context) (map[string][]byte, error) {
				return owner.UsableSecrets("", credentials.chosenSecrets())
			}) != nil {
				return credentials, errors.New("remote MCP launch preparation failed")
			}
			origins := remoteOrigins(metadata.RemoteMCP, choice.MCP)
			if runtime.ConfigureOrigins(origins) != nil {
				return credentials, errors.New("remote MCP launch preparation failed")
			}
			for index, origin := range origins {
				fmt.Fprintf(os.Stderr, "Remote MCP tool prefix %s: server %q, account %q\n", mcpbridge.ToolNamespace(choice.MCP[index]), origin.Server, origin.Account)
			}
			fmt.Fprintln(os.Stderr, "Remote MCP bridge is active for this session's selected connections.")
		}
	}
	// A session without connections can get its first one while it runs.
	if credentials.mcpBridge == nil {
		if credentials.mcpBridge, err = emptyBridge(ctx, func() (map[string][]byte, error) {
			return owner.UsableSecrets("", credentials.chosenSecrets())
		}); err != nil {
			return credentials, errors.New("remote MCP launch preparation failed")
		}
	}
	credentials.live = newLiveConnections(ctx, selected, owner, credentials.mcpBridge, choice.MCP)
	baseGuard, guardErr := owner.OutputGuard(ctx)
	if guardErr != nil || baseGuard == nil {
		if credentials.mcpLaunch != nil {
			return credentials, errors.New("owner output guard is unavailable")
		}
	} else {
		credentials.guard = func(guardCtx context.Context) (*outputguard.Snapshot, error) {
			ownerGuard, err := owner.OutputGuard(guardCtx)
			if err != nil {
				return nil, outputguard.ErrGuard
			}
			if credentials.mcpLaunch == nil {
				return ownerGuard, nil
			}
			launchGuard, err := credentials.mcpLaunch.Guard()
			if err != nil {
				return nil, outputguard.ErrGuard
			}
			merged, err := outputguard.Union(ownerGuard, launchGuard)
			if err != nil {
				return nil, outputguard.ErrGuard
			}
			return merged, nil
		}
	}
	for name, account := range credentials.accounts {
		if !account.direct {
			continue
		}
		if account.live, err = ownerssh.Open(ctx, path, account.profile, owner); err != nil {
			return credentials, ownerssh.ErrUnavailable
		}
		credentials.accounts[name] = account
	}
	if status := credentials.sshStatus(); status.Profile != "" {
		owner.SetSSHStatus(credentials.sshStatus)
	}
	service, err := ownerservice.Start(ctx, owner, ownerservice.DefaultVerifier())
	if err != nil {
		return credentials, err
	}
	credentials.service = service
	return credentials, nil
}

// emptyBridge is a bridge runtime with no connection yet.
func emptyBridge(ctx context.Context, secrets func() (map[string][]byte, error)) (*mcpbridge.Runtime, error) {
	guard, err := outputguard.New(nil)
	if err != nil {
		return nil, err
	}
	bridge, err := mcpbridge.Open(ctx, nil, guard, func(context.Context) error { return nil }, nil)
	if err != nil {
		return nil, err
	}
	return bridge, bridge.BindSecrets(func(context.Context) (map[string][]byte, error) { return secrets() })
}

// HasRemoteMCP reports whether the session started with a remote MCP connection.
func (credentials *Credentials) HasRemoteMCP() bool { return credentials.mcpLaunch != nil }

// remoteOrigins returns the owner database names of each binding, in order.
func remoteOrigins(metadata mcpdirectory.Metadata, bindings []mcpdirectory.Binding) []mcpbridge.Origin {
	origins := make([]mcpbridge.Origin, len(bindings))
	for index, binding := range bindings {
		for _, server := range metadata.Servers {
			if server.ID == binding.ServerID {
				origins[index].Server = server.Name
			}
		}
		for _, account := range metadata.Accounts {
			if account.ID == binding.AccountID {
				origins[index].Account = account.Name
			}
		}
	}
	return origins
}

func installSignedMint(capture *mcpgrant.Capture, owner OwnerSession) (SignedMintFactory, error) {
	factory := ownerSignedMintFactory(owner)
	if factory == nil || capture == nil || capture.SetSignedMint(factory) != nil {
		return nil, errUnsupportedLaunchKind
	}
	return factory, nil
}

func ownerSignedMintFactory(owner OwnerSession) SignedMintFactory {
	manager, ok := owner.(*ownerdb.Manager)
	if !ok || manager == nil {
		return nil
	}
	return func(ctx context.Context, _ mcpgrant.Record, binding mcpdirectory.JackBinding) (mcpgrant.MintedUpstream, error) {
		defer binding.Clear()
		fail := func() (mcpgrant.MintedUpstream, error) { return nil, errUnsupportedLaunchKind }
		if ctx == nil || ctx.Err() != nil {
			return fail()
		}
		route, tunnel, err := signedRoute(ctx, manager, binding)
		if err != nil {
			return fail()
		}
		closeTunnel := func() {
			if tunnel != nil {
				_ = tunnel.Close()
			}
		}
		seed := append([]byte(nil), binding.Seed...)
		serverKey := append([]byte(nil), binding.ServerKey...)
		defer clear(serverKey)
		signer, err := mcpjack.NewSeedSigner(seed)
		clear(seed)
		if err != nil {
			clear(serverKey)
			closeTunnel()
			return fail()
		}
		adapter, err := mcpjack.New(mcpjack.Config{Endpoint: binding.Endpoint(), Audience: binding.Audience, ServerKey: serverKey, Signer: signer, Route: route, Timeout: 30 * time.Second, Encryption: mcpdirectory.EncryptionMode(binding.Encryption)})
		clear(serverKey)
		if err != nil {
			signer.Close()
			closeTunnel()
			return fail()
		}
		closer := &signedTunnelCloser{tunnel: tunnel, signer: signer}
		upstream, err := mcpbridge.NewJackSignedMintedUpstream(adapter, binding, closer)
		if err != nil {
			_ = closer.Close(context.Background())
			return fail()
		}
		if ctx.Err() != nil {
			_ = upstream.Close(context.Background())
			return fail()
		}
		return upstream, nil
	}
}

// signedRoute opens the direct route of a binding, or its pinned SSH tunnel,
// which is opened again with the current state of the account when it ended.
func signedRoute(ctx context.Context, manager *ownerdb.Manager, binding mcpdirectory.JackBinding) (http.RoundTripper, *sshtunnel.Reopening, error) {
	if binding.Direct() {
		route, err := mcpjack.NewDirectRoute(binding.URL)
		return route, nil, err
	}
	target := net.JoinHostPort("127.0.0.1", strconv.Itoa(binding.Port))
	tunnel, err := sshtunnel.NewReopening(ctx, func(ctx context.Context) (*sshtunnel.Tunnel, error) {
		_, status, _, err := manager.MetadataSnapshot()
		if err != nil || status.Pending || status.Err != nil {
			return nil, errUnsupportedLaunchKind
		}
		config, address, hostKeys, err := manager.AgentAccountSSHAt(status.Revision, binding.SSHServerID, binding.SSHAccount)
		if err != nil || config == nil || len(hostKeys) == 0 {
			return nil, errUnsupportedLaunchKind
		}
		return sshtunnel.Open(ctx, sshtunnel.Config{Address: address, ClientConfig: config, HostKeys: hostKeys, Target: target, MaxOpens: 4, OpenTimeout: 10 * time.Second, CloseGrace: 3 * time.Second})
	})
	if err != nil {
		return nil, nil, errUnsupportedLaunchKind
	}
	if ctx.Err() != nil {
		_ = tunnel.Close()
		return nil, nil, errUnsupportedLaunchKind
	}
	route, err := mcpjack.NewLoopbackRoute(target, tunnel.Dial)
	if err != nil {
		_ = tunnel.Close()
		return nil, nil, errUnsupportedLaunchKind
	}
	return route, tunnel, nil
}

type signedTunnelCloser struct {
	tunnel *sshtunnel.Reopening
	signer *mcpjack.SeedSigner
}

func (closer *signedTunnelCloser) Close(context.Context) error {
	if closer == nil {
		return nil
	}
	if closer.signer != nil {
		closer.signer.Close()
		closer.signer = nil
	}
	if closer.tunnel == nil {
		return nil
	}
	err := closer.tunnel.Close()
	closer.tunnel = nil
	return err
}

var errOwnerShutdown = errors.New("owner session could not close safely; inspect database persistence and pending recovery before retrying")

var errUnsupportedLaunchKind = errors.New("remote MCP launch capability unavailable")

func mapLaunchUpstream(kind string, upstream mcpgrant.MintedUpstream) (mcpbridge.UpstreamHandle, error) {
	if upstream == nil {
		return nil, errUnsupportedLaunchKind
	}
	switch kind {
	case "generic":
		return &mcpbridge.LaunchUpstream{Upstream: upstream}, nil
	case "signed":
		return &mcpbridge.SignedLaunchUpstream{Upstream: upstream}, nil
	default:
		return nil, errUnsupportedLaunchKind
	}
}

// ErrOwnerShutdown is reported by Finish whenever any close stage fails.
var ErrOwnerShutdown error = errOwnerShutdown

// Finish closes the owned session state in dependency order: channels,
// bridge (which joins the launch), launch, capture, service, then owner. Any
// failure reports code 1 and ErrOwnerShutdown and leaves the remaining
// stages untouched.
func (credentials *Credentials) Finish(code *int, result *error) {
	if credentials == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	failed := false
	if credentials.live != nil {
		credentials.live.manager.SetSessionControl(nil)
		if credentials.live.close(ctx) != nil {
			*code, *result = 1, errOwnerShutdown
			return
		}
		credentials.live = nil
	}
	if credentials.channels != nil {
		if credentials.channels.Close(ctx) != nil {
			*code, *result = 1, errOwnerShutdown
			return
		}
		credentials.channels = nil
	}
	if credentials.mcpBridge != nil {
		if credentials.mcpBridge.Close(ctx) != nil {
			*code, *result = 1, errOwnerShutdown
			return
		}
		// Bridge close already joined the SDK sessions and closed the launch;
		// clearing both prevents double close.
		credentials.mcpBridge, credentials.mcpLaunch = nil, nil
	}
	if credentials.mcpLaunch != nil {
		if credentials.mcpLaunch.Close(ctx) != nil {
			*code, *result = 1, errOwnerShutdown
			return
		}
		credentials.mcpLaunch = nil
	}
	if credentials.capture != nil {
		if credentials.capture.Close(ctx) != nil {
			*code, *result = 1, errOwnerShutdown
			return
		}
		credentials.capture = nil
	}
	if credentials.service != nil {
		failed = credentials.service.Close(ctx) != nil || failed
		select {
		case <-credentials.service.Done():
		default:
			*code, *result = 1, errOwnerShutdown
			return // Parent key and role must outlive unfinished peers.
		}
	}
	if credentials.owner != nil && credentials.owner.Close(ctx) != nil {
		failed = true
	}
	if failed {
		*code, *result = 1, errOwnerShutdown
	}
}

// PrepareMCPBootstrapOutput wraps a known guard with a one-shot setup hook
// that installs a mandatory token snapshot before the MCP bootstrap session
// starts; until then the provider refuses to resolve.
func PrepareMCPBootstrapOutput(ctx context.Context, known remote.GuardProvider, runtime *mcpbridge.Runtime) (remote.GuardProvider, func(*outputguard.Snapshot) error) {
	var mu sync.RWMutex
	var mandatory *outputguard.Snapshot
	attempted := false
	var provider remote.GuardProvider
	setup := func(snapshot *outputguard.Snapshot) error {
		mu.Lock()
		defer mu.Unlock()
		if attempted {
			return mcpchannel.ErrSetup
		}
		attempted = true
		if snapshot == nil || known == nil || ctx == nil || ctx.Err() != nil {
			return mcpchannel.ErrSetup
		}
		knownSnapshot, err := known(ctx)
		if err != nil || knownSnapshot == nil {
			return mcpchannel.ErrSetup
		}
		if _, err := outputguard.Union(knownSnapshot, snapshot); err != nil || ctx.Err() != nil {
			return mcpchannel.ErrSetup
		}
		if runtime != nil && (runtime.ConfigureOutput(knownSnapshot, snapshot) != nil || runtime.BindOutputSource(provider) != nil) {
			return mcpchannel.ErrSetup
		}
		if ctx.Err() != nil {
			return mcpchannel.ErrSetup
		}
		mandatory = snapshot
		return nil
	}
	provider = func(ctx context.Context) (*outputguard.Snapshot, error) {
		if ctx == nil || ctx.Err() != nil || known == nil {
			return nil, outputguard.ErrGuard
		}
		knownSnapshot, err := known(ctx)
		if err != nil || knownSnapshot == nil {
			return nil, outputguard.ErrGuard
		}
		mu.RLock()
		tokenSnapshot := mandatory
		mu.RUnlock()
		if tokenSnapshot == nil {
			return nil, outputguard.ErrGuard
		}
		combined, err := outputguard.Union(knownSnapshot, tokenSnapshot)
		if err != nil || ctx.Err() != nil {
			return nil, outputguard.ErrGuard
		}
		return combined, nil
	}
	return provider, setup
}

// PrepareRemoteMCPChannels opens the owned channel set in front of an active
// bridge, records it on the credentials so Finish closes it first, configures
// the bridge output, and returns the combined guard plus the encoded channel
// descriptors for the bootstrap envelope. Without an active bridge the known
// guard passes through unchanged.
func (credentials *Credentials) PrepareRemoteMCPChannels(ctx context.Context, known remote.GuardProvider, ttl time.Duration) (remote.GuardProvider, string, error) {
	if credentials == nil || credentials.mcpBridge == nil {
		return known, "", nil
	}
	if ctx == nil || known == nil {
		return nil, "", mcpchannel.ErrSetup
	}
	knownSnapshot, err := known(ctx)
	live := credentials.live
	if err != nil || knownSnapshot == nil || credentials.mcpLaunch == nil && live == nil {
		return nil, "", mcpchannel.ErrSetup
	}
	var sets []*mcpchannel.ChannelSet
	if credentials.mcpLaunch != nil {
		upstreams := credentials.mcpLaunch.Upstreams()
		channels, err := mcpchannel.Open(ctx, len(upstreams), ttl, func(ordinal int) mcpchannel.Handler {
			return remoteChannelHandler{bridge: credentials.mcpBridge, ordinal: ordinal}
		})
		if channels != nil {
			credentials.channels = channels
		}
		if err != nil || channels == nil {
			return nil, "", mcpchannel.ErrSetup
		}
		sets = append(sets, channels)
	}
	if live != nil {
		control, err := mcpchannel.OpenAt(ctx, mcpchannel.ControlOrdinal, 1, ttl, func(int) mcpchannel.Handler { return controlHandler{live} })
		if control != nil {
			live.control = control
		}
		if err != nil || control == nil {
			return nil, "", mcpchannel.ErrSetup
		}
		sets = append(sets, control)
	}
	var descriptors []mcpchannel.Descriptor
	mandatory := sets[0].OutputGuard()
	for i, set := range sets {
		descriptors = append(descriptors, set.Descriptors()...)
		if i > 0 {
			if mandatory, err = set.GuardWith(mandatory); err != nil {
				return nil, "", mcpchannel.ErrSetup
			}
		}
	}
	if credentials.mcpBridge.ConfigureOutput(knownSnapshot, mandatory) != nil {
		return nil, "", mcpchannel.ErrSetup
	}
	wrapped := func(guardCtx context.Context) (*outputguard.Snapshot, error) {
		snapshot, guardErr := known(guardCtx)
		if guardErr != nil || snapshot == nil {
			return nil, outputguard.ErrGuard
		}
		combined, unionErr := outputguard.Union(snapshot, mandatory)
		if unionErr == nil && live != nil {
			combined, unionErr = live.guard(combined)
		}
		if unionErr != nil {
			return nil, outputguard.ErrGuard
		}
		return combined, nil
	}
	encoded, err := mcpchannel.EncodeDescriptors(descriptors)
	if err != nil {
		return nil, "", mcpchannel.ErrSetup
	}
	if live != nil {
		live.ttl = ttl
		live.manager.SetSessionControl(live)
	}
	return wrapped, encoded, nil
}

type remoteOrdinal struct {
	Ordinal int `json:"ordinal"`
}

type remoteChannelHandler struct {
	bridge  *mcpbridge.Runtime
	ordinal int
}

func (h remoteChannelHandler) Close(ctx context.Context) error {
	return h.bridge.CloseBinding(ctx, h.ordinal)
}

func (h remoteChannelHandler) Describe(ctx context.Context) ([]byte, error) {
	request, err := wire.Encode(remoteOrdinal{Ordinal: h.ordinal})
	if err != nil {
		return nil, mcpchannel.ErrSetup
	}
	reply, handled := h.bridge.Handle(ctx, wire.Request{Operation: mcpbridge.OpDescribe, Data: request})
	if !handled || !reply.OK {
		return nil, mcpchannel.ErrSetup
	}
	var envelope mcpbridge.InventoryEnvelope
	if wire.Decode(reply.Data, &envelope) != nil || envelope.Inventory == "" || len(envelope.Inventory) > mcpchannel.MaxInventoryBytes {
		return nil, mcpchannel.ErrSetup
	}
	if _, err := mcpjson.Decode([]byte(envelope.Inventory), mcpchannel.MaxInventoryBytes, 32, mcpbridge.MaxMaskNodes); err != nil {
		return nil, mcpchannel.ErrSetup
	}
	decoder := json.NewDecoder(bytes.NewReader([]byte(envelope.Inventory)))
	decoder.UseNumber()
	var inventory mcpbridge.InventoryOutput
	if decoder.Decode(&inventory) != nil || inventory.Ordinal != h.ordinal {
		return nil, mcpchannel.ErrSetup
	}
	return []byte(envelope.Inventory), nil
}

func (h remoteChannelHandler) Call(ctx context.Context, tool string, raw []byte) ([]byte, error) {
	request, err := wire.Encode(mcpbridge.CallInput{Ordinal: h.ordinal, Tool: tool, Arguments: string(raw)})
	if err != nil {
		return nil, mcpchannel.ErrSetup
	}
	reply, handled := h.bridge.Handle(ctx, wire.Request{Operation: mcpbridge.OpCall, Data: request})
	if !handled || !reply.OK {
		return nil, mcpchannel.ErrSetup
	}
	var output mcpbridge.CallOutput
	if wire.Decode(reply.Data, &output) != nil || len(output.Result) > mcpchannel.MaxResultBytes || !json.Valid([]byte(output.Result)) {
		return nil, mcpchannel.ErrSetup
	}
	return []byte(output.Result), nil
}

// agentSSHSetup pairs the runner with an optional live SSH admission runtime
// and the secrets that a command may name as {{KEY}}.
type agentSSHSetup struct {
	runner   remote.Runner
	accounts map[string]sshAccount
	secrets  secretjobs.Source
}

func (setup agentSSHSetup) live() bool {
	for _, account := range setup.accounts {
		if account.live != nil {
			return true
		}
	}
	return false
}

// admit prepares one job with the current state of the account. A proxied
// account keeps the state from the start of the session.
func (setup agentSSHSetup) admit(ctx context.Context, target, command string) (remote.AdmittedOperation, bool, error) {
	account, ok := setup.accounts[target]
	if !ok {
		return remote.AdmittedOperation{}, false, remote.ErrAdmission
	}
	if account.live == nil {
		return remote.AdmittedOperation{Runner: setup.runner}, false, nil
	}
	operation, err := account.live.Admit(ctx, account.profile, command)
	if run := operation.Runner; run != nil {
		operation.Runner = func(ctx context.Context, _, command string, stdout, stderr io.Writer) (int, error) {
			return run(ctx, account.profile, command, stdout, stderr)
		}
	}
	return operation, true, err
}

func (setup agentSSHSetup) manager(ctx context.Context, targets []string, guard remote.GuardProvider, noOutputFilter bool) *remote.Manager {
	if !setup.live() {
		return remote.NewGuardedManager(ctx, targets, secretjobs.Runner(setup.runner, setup.secrets), guard)
	}
	return remote.NewAdmittedManager(ctx, targets, secretjobs.Admission(func(admitCtx context.Context, target, command string) (remote.AdmittedOperation, error) {
		if guard == nil {
			return remote.AdmittedOperation{}, remote.ErrAdmission
		}
		extra, err := guard(admitCtx)
		if err != nil || extra == nil {
			return remote.AdmittedOperation{}, remote.ErrAdmission
		}
		operation, live, err := setup.admit(admitCtx, target, command)
		if err != nil {
			return remote.AdmittedOperation{}, remote.ErrAdmission
		}
		if noOutputFilter || !live {
			// Keep mandatory upstream masks while bypassing known-literal filtering.
			operation.Guard = extra
			return operation, nil
		}
		merged, err := outputguard.Union(operation.Guard, extra)
		if err != nil {
			return remote.AdmittedOperation{}, remote.ErrAdmission
		}
		operation.Guard = merged
		return operation, nil
	}, setup.secrets, !noOutputFilter))
}

// Manager builds the session remote manager: a guarded manager when no live
// SSH admission runtime is present, an admitted manager otherwise, merging
// or bypassing the known-literal output filter as requested.
func (credentials *Credentials) Manager(ctx context.Context, targets []string, guard remote.GuardProvider, noOutputFilter bool) *remote.Manager {
	setup := agentSSHSetup{runner: credentials.runner, accounts: credentials.accounts}
	if database := credentials.OwnerDatabase(); database != nil {
		setup.secrets = func(target string) (map[string][]byte, error) {
			return database.UsableSecrets(credentials.accounts[target].profile, credentials.chosenSecrets())
		}
	}
	return setup.manager(ctx, targets, guard, noOutputFilter)
}
