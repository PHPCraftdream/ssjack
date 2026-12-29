package remotelink

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpbridge"
	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpgrant"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
)

// connection is one remote MCP connection in use.
type connection struct {
	ordinal int
	channel *mcpchannel.ChannelSet // nil for a connection of the start
	renewed uint64                 // how often it was opened again
}

// Connections are the remote MCP connections of a running session. The
// owner changes them through the owner channel; the bridge follows them over
// the control channel.
type Connections struct {
	ctx     context.Context // of the session
	profile string          // the SSH context of the session
	manager *ownerdb.Manager
	bridge  *mcpbridge.Runtime
	ttl     time.Duration // of a channel until the bridge attaches

	change sync.Mutex // one attach, detach or close at a time

	mu     sync.Mutex
	used   map[string]*connection // by account id
	masked *outputguard.Snapshot  // everything the connections ever had to mask
	// control is the channel of the bridge.
	control    *mcpchannel.ChannelSet
	generation uint64
	changed    chan struct{} // closed and replaced on every change
	closed     bool

	stopRetry context.CancelFunc
	retried   chan struct{} // closed once the retries ended
}

func NewConnections(ctx context.Context, profile string, manager *ownerdb.Manager, bridge *mcpbridge.Runtime, started []mcpdirectory.Binding) *Connections {
	live := &Connections{ctx: ctx, profile: profile, manager: manager, bridge: bridge, used: map[string]*connection{}, changed: make(chan struct{})}
	for ordinal, binding := range started {
		live.used[binding.AccountID] = &connection{ordinal: ordinal}
	}
	return live
}

// sessionBinding is the current binding of an account and its names.
func sessionBinding(directory mcpdirectory.Metadata, accountID string) (mcpdirectory.Binding, mcpbridge.Origin, bool) {
	for _, account := range directory.Accounts {
		if account.ID != accountID {
			continue
		}
		for _, server := range directory.Servers {
			if server.ID == account.ServerID {
				return mcpdirectory.Binding{ServerID: server.ID, AccountID: account.ID, ServerRevision: server.Revision, AccountRevision: account.Revision},
					mcpbridge.Origin{Server: server.Name, Account: account.Name}, server.Enabled && account.Enabled
			}
		}
	}
	return mcpdirectory.Binding{}, mcpbridge.Origin{}, false
}

func (live *Connections) usable(accountID string) (*connection, bool) {
	live.mu.Lock()
	defer live.mu.Unlock()
	return live.used[accountID], !live.closed
}

// Attach connects one account of the database to the running session.
func (live *Connections) Attach(ctx context.Context, accountID string) error {
	live.change.Lock()
	defer live.change.Unlock()
	if used, open := live.usable(accountID); used != nil || !open || ctx.Err() != nil {
		return ownerdb.ErrConnection
	}
	return live.attach(ctx, accountID)
}

// mint issues the capability of an account as the database records it now.
func (live *Connections) mint(accountID string) (mcpdirectory.Binding, mcpbridge.Origin, *mcpgrant.Launch, error) {
	metadata, status, digest, err := live.manager.MetadataSnapshot()
	if err != nil || status.Err != nil || status.Pending || status.Revision != status.SavedRevision {
		return mcpdirectory.Binding{}, mcpbridge.Origin{}, nil, ownerdb.ErrPending
	}
	binding, origin, ok := sessionBinding(metadata.RemoteMCP, accountID)
	if !ok {
		return mcpdirectory.Binding{}, mcpbridge.Origin{}, nil, ownerdb.ErrConnection
	}
	launch, err := live.issue(status.Revision, digest, binding)
	if err != nil {
		return mcpdirectory.Binding{}, mcpbridge.Origin{}, nil, ownerdb.ErrConnection
	}
	return binding, origin, launch, nil
}

// attach adds the account to the bridge and publishes it; change is held.
func (live *Connections) attach(ctx context.Context, accountID string) error {
	binding, origin, launch, err := live.mint(accountID)
	if err != nil {
		return err
	}
	handle, guard, err := capability(launch)
	var ordinal int
	if err == nil {
		// The bridge owns the launch from here on.
		ordinal, err = live.bridge.Attach(handle, binding, origin, guard, launch.Close)
	}
	if err != nil {
		_ = launch.Close(ctx)
		return ownerdb.ErrConnection
	}
	handler := ChannelHandler{Bridge: live.bridge, Ordinal: ordinal}
	// The server must answer now: the owner is waiting for the result.
	_, err = handler.Describe(ctx)
	var channel *mcpchannel.ChannelSet
	if err == nil {
		channel, err = mcpchannel.OpenAt(live.ctx, ordinal, 1, live.ttl, func(int) mcpchannel.Handler { return handler })
	}
	if err == nil {
		err = live.bridge.AddOutput(channel.OutputGuard())
	}
	if err == nil {
		err = live.mask(guard, channel.OutputGuard())
	}
	if err != nil {
		// The time of the owner's command may be over; closing has its own.
		drop, stop := context.WithTimeout(context.Background(), dropBudget)
		defer stop()
		if channel != nil {
			_ = channel.Close(drop)
		}
		_ = live.bridge.Detach(drop, ordinal)
		return ownerdb.ErrConnection
	}
	live.publish(func() { live.used[accountID] = &connection{ordinal: ordinal, channel: channel} })
	return nil
}

// mask keeps values out of every later output of the session.
func (live *Connections) mask(guards ...*outputguard.Snapshot) error {
	live.mu.Lock()
	defer live.mu.Unlock()
	masked := live.masked
	for _, guard := range guards {
		if masked == nil {
			masked = guard
			continue
		}
		union, err := outputguard.Union(masked, guard)
		if err != nil {
			return err
		}
		masked = union
	}
	live.masked = masked
	return nil
}

// issue mints the capability of one binding; it lives as long as the session.
func (live *Connections) issue(revision uint64, digest [32]byte, binding mcpdirectory.Binding) (*mcpgrant.Launch, error) {
	bindings := []mcpdirectory.Binding{binding}
	capture, err := live.manager.RemoteMCPCaptureAt(live.ctx, revision, digest, live.profile, bindings)
	if err != nil {
		return nil, err
	}
	defer func() { _ = capture.Close(context.Background()) }()
	if capture.HasJackBindings() {
		if _, err := InstallSignedMint(capture, live.manager); err != nil {
			return nil, err
		}
	}
	return capture.Issue(live.ctx, live.profile, revision, bindings)
}

// capability is what a bridge takes of the launch of one binding.
func capability(launch *mcpgrant.Launch) (mcpbridge.UpstreamHandle, *outputguard.Snapshot, error) {
	upstreams, kinds := launch.Upstreams(), launch.Kinds()
	if len(upstreams) != 1 || len(kinds) != 1 {
		return nil, nil, ownerdb.ErrConnection
	}
	handle, err := MapLaunchUpstream(kinds[0], upstreams[0])
	if err != nil {
		return nil, nil, err
	}
	guard, err := launch.Guard()
	return handle, guard, err
}

// Detach disconnects one account for the rest of the session or until it is
// attached again.
func (live *Connections) Detach(ctx context.Context, accountID string) error {
	live.change.Lock()
	defer live.change.Unlock()
	used, open := live.usable(accountID)
	if used == nil || !open {
		return ownerdb.ErrConnection
	}
	err := live.retire(ctx, used)
	live.publish(func() { delete(live.used, accountID) })
	return err
}

// retire closes a connection; change is held.
func (live *Connections) retire(ctx context.Context, used *connection) error {
	// The bridge first: no later call reaches the server, whatever closing says.
	err := live.bridge.Detach(ctx, used.ordinal)
	if used.channel != nil && used.channel.Close(ctx) != nil {
		err = ownerdb.ErrConnection
	}
	if err != nil {
		return ownerdb.ErrConnection
	}
	return nil
}

// Attached returns the account ids in use.
func (live *Connections) Attached() []string {
	live.mu.Lock()
	defer live.mu.Unlock()
	ids := make([]string, 0, len(live.used))
	for id := range live.used {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func (live *Connections) publish(change func()) {
	live.mu.Lock()
	defer live.mu.Unlock()
	change()
	live.generation++
	close(live.changed)
	live.changed = make(chan struct{})
}

// wait returns the state once it differs from seen, or when ctx or the wait ends.
func (live *Connections) wait(ctx context.Context, seen uint64) mcpchannel.Changes {
	timer := time.NewTimer(mcpchannel.ChangesWait)
	defer timer.Stop()
	live.mu.Lock()
	generation, changed := live.generation, live.changed
	live.mu.Unlock()
	if generation == seen {
		select {
		case <-changed:
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	live.mu.Lock()
	defer live.mu.Unlock()
	state := mcpchannel.Changes{Generation: live.generation, Active: []int{}, Added: []mcpchannel.Descriptor{}, Renewed: map[int]uint64{}}
	for _, used := range live.used {
		state.Active = append(state.Active, used.ordinal)
		if used.renewed != 0 {
			state.Renewed[used.ordinal] = used.renewed
		}
		if used.channel != nil {
			state.Added = append(state.Added, used.channel.Descriptors()...)
		}
	}
	slices.Sort(state.Active)
	slices.SortFunc(state.Added, func(a, b mcpchannel.Descriptor) int { return a.Ordinal - b.Ordinal })
	return state
}

// Guard adds to snapshot everything the attached connections must mask.
func (live *Connections) Guard(snapshot *outputguard.Snapshot) (*outputguard.Snapshot, error) {
	live.mu.Lock()
	masked := live.masked
	live.mu.Unlock()
	if masked == nil {
		return snapshot, nil
	}
	return outputguard.Union(snapshot, masked)
}

// Close takes the session from the owner channel and ends the channels; the
// bridge closes the launches.
func (live *Connections) Close(ctx context.Context) error {
	live.manager.SetSessionControl(nil)
	if live.stopRetry != nil {
		live.stopRetry()
		select {
		case <-live.retried:
		case <-ctx.Done():
			return mcpchannel.ErrCleanup
		}
	}
	live.change.Lock()
	defer live.change.Unlock()
	live.mu.Lock()
	live.closed = true
	var sets []*mcpchannel.ChannelSet
	if live.control != nil {
		sets = append(sets, live.control)
	}
	for _, used := range live.used {
		if used.channel != nil {
			sets = append(sets, used.channel)
		}
	}
	live.mu.Unlock()
	// One that does not close must not keep the others open.
	var failed error
	for _, set := range sets {
		if err := set.Close(ctx); err != nil && failed == nil {
			failed = err
		}
	}
	return failed
}

// OpenControl opens the channel over which the bridge follows the connections.
// ttl also bounds the attachment of every later channel.
func (live *Connections) OpenControl(ctx context.Context, ttl time.Duration) (*mcpchannel.ChannelSet, error) {
	live.ttl = ttl
	control, err := mcpchannel.OpenAt(ctx, mcpchannel.ControlOrdinal, 1, ttl, func(int) mcpchannel.Handler { return controlHandler{live} })
	if control != nil {
		live.mu.Lock()
		live.control = control
		live.mu.Unlock()
		// Only the bridge, which follows this channel, can show what comes back.
		var retrying context.Context
		retrying, live.stopRetry = context.WithCancel(live.ctx)
		live.retried = make(chan struct{})
		go live.retry(retrying)
	}
	return control, err
}

// Register lets the owner channel change the connections.
func (live *Connections) Register() { live.manager.SetSessionControl(live) }

// controlHandler serves the control channel; it gives no access to a server.
type controlHandler struct{ live *Connections }

func (controlHandler) Describe(context.Context) ([]byte, error) { return []byte("{}"), nil }

func (handler controlHandler) Call(ctx context.Context, tool string, raw []byte) ([]byte, error) {
	var input mcpchannel.ChangesInput
	if tool != mcpchannel.ChangesTool || json.Unmarshal(raw, &input) != nil {
		return nil, mcpchannel.ErrSetup
	}
	return json.Marshal(handler.live.wait(ctx, input.Seen))
}
