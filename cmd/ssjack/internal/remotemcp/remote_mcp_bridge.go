package remotemcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/PHPCraftdream/ssjack/internal/mcpbridge"
	"github.com/PHPCraftdream/ssjack/internal/mcpchannel"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	mcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

const remoteMCPRegistrationBudget = 15 * time.Second
const maxRemoteMCPActiveCalls = 32 // running and waiting; the keeper runs four
const maxRemoteMCPCalls = 1 << 20
const maxRemoteMCPTools = mcpchannel.MaxChannels * mcpbridge.MaxInventoryTools

type remoteMCPRegistration struct {
	ctx         context.Context
	cancel      context.CancelFunc
	done        chan struct{}
	followed    chan struct{} // closed when follow ended
	mu          sync.Mutex
	clients     []*mcpchannel.Client
	closing     bool
	active      int
	messages    int
	activeDone  chan struct{}
	cleanupOnce sync.Once
	cleanupDone chan struct{}
	// tools maps each registered remote name to the only channel serving it.
	tools map[string]*remoteChannel
	// channels are the connected channels by ordinal; one goroutine uses them.
	channels map[int]*remoteChannel
	// slots mirrors the keeper's limit of concurrent operations.
	slots chan struct{}
}

type remoteChannel struct {
	client  *mcpchannel.Client
	ordinal int
	gate    chan struct{} // one channel request at a time
	read    bool          // the tools were read
	renewed uint64        // the state of the connection they were read in
}

// remoteInventory has no channel when connecting failed and no tools when
// reading them did.
type remoteInventory struct {
	channel *remoteChannel
	tools   []mcp.Tool
}

func startRemoteMCPRegistration(parent context.Context, descriptors []mcpchannel.Descriptor, server *mcp.Server) *remoteMCPRegistration {
	// The keeper refuses an expired descriptor; an attached one has no time limit.
	ctx, cancel := context.WithCancel(parent)
	var control *mcpchannel.Descriptor
	connections := make([]mcpchannel.Descriptor, 0, len(descriptors))
	for _, descriptor := range descriptors {
		if descriptor.Ordinal == mcpchannel.ControlOrdinal {
			control = &descriptor
		} else {
			connections = append(connections, descriptor)
		}
	}
	registration := &remoteMCPRegistration{ctx: ctx, cancel: cancel, done: make(chan struct{}), followed: make(chan struct{}), activeDone: closedRegistrationSignal(), cleanupDone: make(chan struct{}),
		tools: map[string]*remoteChannel{}, channels: map[int]*remoteChannel{}, slots: make(chan struct{}, mcpbridge.MaxActiveOperations), messages: len(connections)}
	server.AddReceivingMiddleware(registration.refreshToolList)
	context.AfterFunc(ctx, func() { registration.cleanupOnce.Do(func() { go registration.cleanup() }) })
	go func() {
		defer close(registration.followed)
		func() {
			defer close(registration.done)
			registration.register(ctx, connections, server)
		}()
		if control != nil && ctx.Err() == nil {
			registration.follow(ctx, *control, server)
		}
	}()
	return registration
}

func closedRegistrationSignal() chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}

func (r *remoteMCPRegistration) beginCall() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.ctx.Err() != nil || r.active >= maxRemoteMCPActiveCalls || r.messages >= maxRemoteMCPCalls {
		return false
	}
	if r.active == 0 {
		r.activeDone = make(chan struct{})
	}
	r.active++
	r.messages++
	return true
}

func (r *remoteMCPRegistration) endCall() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.active--
	if r.active == 0 {
		close(r.activeDone)
	}
}

func (r *remoteMCPRegistration) retain(client *mcpchannel.Client) bool {
	r.mu.Lock()
	if r.closing || r.ctx.Err() != nil {
		r.mu.Unlock()
		client.Close()
		return false
	}
	r.clients = append(r.clients, client)
	r.mu.Unlock()
	return true
}

func (r *remoteMCPRegistration) Close(ctx context.Context) error {
	if ctx == nil {
		return mcpchannel.ErrCleanup
	}
	r.cleanupOnce.Do(func() { go r.cleanup() })
	select {
	case <-r.cleanupDone:
		return nil
	case <-ctx.Done():
		return mcpchannel.ErrCleanup
	}
}

func (r *remoteMCPRegistration) cleanup() {
	r.cancel()
	r.mu.Lock()
	r.closing = true
	clients := append([]*mcpchannel.Client(nil), r.clients...)
	activeDone := r.activeDone
	r.mu.Unlock()
	for _, client := range clients {
		client.Close()
	}
	<-r.done
	<-r.followed
	<-activeDone
	close(r.cleanupDone)
}

func (r *remoteMCPRegistration) register(ctx context.Context, descriptors []mcpchannel.Descriptor, server *mcp.Server) {
	results := make(chan remoteInventory, len(descriptors))
	semaphore := make(chan struct{}, 4)
	var workers sync.WaitGroup
	for _, descriptor := range descriptors {
		descriptor := descriptor
		workers.Add(1)
		go func() {
			defer workers.Done()
			select {
			case semaphore <- struct{}{}:
				defer func() { <-semaphore }()
			case <-ctx.Done():
				results <- remoteInventory{}
				return
			}
			results <- r.fetch(ctx, descriptor)
		}()
	}
	workers.Wait()
	close(results)
	if ctx.Err() != nil {
		return
	}
	all := make([]remoteInventory, 0, len(descriptors))
	for inventory := range results {
		all = append(all, inventory)
	}
	if ctx.Err() != nil {
		return
	}
	r.add(server, all)
}

// fetch attaches one channel and reads its tools.
func (r *remoteMCPRegistration) fetch(ctx context.Context, descriptor mcpchannel.Descriptor) remoteInventory {
	operation, cancel := context.WithTimeout(ctx, mcpchannel.ExchangeBudget)
	defer cancel()
	client, err := mcpchannel.Connect(operation, descriptor)
	if client == nil || err != nil {
		if client != nil {
			client.Close()
		}
		return remoteInventory{}
	}
	if !r.retain(client) {
		return remoteInventory{}
	}
	inventory := remoteInventory{channel: &remoteChannel{client: client, ordinal: descriptor.Ordinal, gate: make(chan struct{}, 1)}}
	if data, err := client.Describe(operation); err == nil {
		inventory.tools, _ = decodeRemoteInventory(data, descriptor.Ordinal)
	}
	return inventory
}

// add registers the tools of the fetched channels, in ordinal order. A channel
// without tools is kept: they are read when its server answers.
func (r *remoteMCPRegistration) add(server *mcp.Server, fetched []remoteInventory) {
	failed := false
	all := make([]remoteInventory, 0, len(fetched))
	for _, inventory := range fetched {
		if inventory.channel == nil {
			failed = true
			continue
		}
		all = append(all, inventory)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].channel.ordinal < all[j].channel.ordinal })
	for _, inventory := range all {
		r.channels[inventory.channel.ordinal] = inventory.channel
		inventory.channel.read = inventory.tools != nil
		if !inventory.channel.read || !r.offer(server, inventory.channel, inventory.tools) {
			failed = true
		}
	}
	if failed {
		fmt.Fprintln(os.Stderr, "Some remote MCP connections are unavailable; ssjack tries them again.")
	}
}

// offer makes tools the ones of the channel. It refuses all of them when one has
// the name of a tool of another channel.
func (r *remoteMCPRegistration) offer(server *mcp.Server, channel *remoteChannel, tools []mcp.Tool) bool {
	names := make(map[string]bool, len(tools))
	for _, tool := range tools {
		names[tool.Name] = true
	}
	var gone []string
	r.mu.Lock()
	others := 0
	valid := len(names) == len(tools) && len(tools) <= mcpbridge.MaxInventoryTools
	for name, owner := range r.tools {
		if owner != channel {
			others++
			valid = valid && !names[name]
		} else if !names[name] {
			gone = append(gone, name)
		}
	}
	if valid = valid && others+len(tools) <= maxRemoteMCPTools; valid {
		for _, name := range gone {
			delete(r.tools, name)
		}
		for name := range names {
			r.tools[name] = channel
		}
	}
	r.mu.Unlock()
	if !valid {
		return false
	}
	if len(gone) != 0 {
		server.RemoveTools(gone...)
	}
	for _, tool := range tools {
		// Only the binding is stored: every listing fetches the metadata anew.
		server.AddTool(&mcp.Tool{Name: tool.Name, InputSchema: map[string]any{"type": "object"}}, remoteMCPTool(r, channel, tool.Name))
	}
	return true
}

// renew reads the tools of every channel whose connection was opened again, or
// that has given none yet.
func (r *remoteMCPRegistration) renew(ctx context.Context, server *mcp.Server, renewed map[int]uint64) {
	for ordinal, channel := range r.channels {
		if channel.read && channel.renewed == renewed[ordinal] {
			continue
		}
		tools, ok := r.refresh(ctx, channel)
		if !ok {
			continue // the next answer of the control channel tries again
		}
		channel.read, channel.renewed = true, renewed[ordinal]
		if !r.offer(server, channel, tools) {
			fmt.Fprintln(os.Stderr, "A remote MCP connection has tool names that are taken; its tools were not changed.")
		}
	}
}

// reserve waits for the channel and for a keeper operation slot.
func (r *remoteMCPRegistration) reserve(ctx context.Context, channel *remoteChannel) (func(), bool) {
	select {
	case channel.gate <- struct{}{}:
	case <-ctx.Done():
		return nil, false
	}
	select {
	case r.slots <- struct{}{}:
	case <-ctx.Done():
		<-channel.gate
		return nil, false
	}
	return func() { <-r.slots; <-channel.gate }, true
}

// spendMessage counts listing refreshes against the same budget as calls.
func (r *remoteMCPRegistration) spendMessage() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closing || r.ctx.Err() != nil || r.messages >= maxRemoteMCPCalls {
		return false
	}
	r.messages++
	return true
}

// refresh asks the keeper for the inventory masked with its current snapshot.
func (r *remoteMCPRegistration) refresh(ctx context.Context, channel *remoteChannel) ([]mcp.Tool, bool) {
	waitCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.ctx, cancel)
	defer func() { stop(); cancel() }()
	release, ok := r.reserve(waitCtx, channel)
	if !ok {
		return nil, false
	}
	defer release()
	if !r.spendMessage() {
		return nil, false
	}
	// Not the request context: canceling an exchange drops the connection.
	operation, done := context.WithTimeout(r.ctx, mcpchannel.ExchangeBudget)
	defer done()
	data, err := channel.client.Describe(operation)
	if err != nil {
		return nil, false
	}
	tools, err := decodeRemoteInventory(data, channel.ordinal)
	return tools, err == nil
}

// currentTools replaces stored remote entries with fresh ones. An entry that
// cannot be refreshed is left out; names the upstream adds are ignored.
func (r *remoteMCPRegistration) currentTools(ctx context.Context, listed []*mcp.Tool) []*mcp.Tool {
	owners := make(map[string]*remoteChannel, len(listed))
	channels := map[*remoteChannel]bool{}
	r.mu.Lock()
	for _, tool := range listed {
		if channel := r.tools[tool.Name]; channel != nil {
			owners[tool.Name], channels[channel] = channel, true
		}
	}
	r.mu.Unlock()
	var mu sync.Mutex
	var workers sync.WaitGroup
	fresh := make(map[string]*mcp.Tool, len(owners))
	for channel := range channels {
		workers.Add(1)
		go func() {
			defer workers.Done()
			tools, ok := r.refresh(ctx, channel)
			if !ok {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for i := range tools {
				if owners[tools[i].Name] == channel {
					fresh[tools[i].Name] = &tools[i]
				}
			}
		}()
	}
	workers.Wait()
	current := make([]*mcp.Tool, 0, len(listed))
	for _, tool := range listed {
		if owners[tool.Name] == nil {
			current = append(current, tool)
		} else if updated := fresh[tool.Name]; updated != nil {
			current = append(current, updated)
		}
	}
	return current
}

func (r *remoteMCPRegistration) refreshToolList(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		result, err := next(ctx, method, req)
		if err != nil || method != "tools/list" {
			return result, err
		}
		if listing, ok := result.(*mcp.ListToolsResult); ok && listing != nil {
			listing.Tools = r.currentTools(ctx, listing.Tools)
		}
		return result, nil
	}
}

type remoteInventoryTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Schema      map[string]any `json:"schema"`
}

type remoteInventoryOutput struct {
	Ordinal int                   `json:"ordinal"`
	Tools   []remoteInventoryTool `json:"tools"`
}

func decodeRemoteInventory(data []byte, ordinal int) ([]mcp.Tool, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	var inventory remoteInventoryOutput
	if err := decoder.Decode(&inventory); err != nil || inventory.Ordinal != ordinal || len(inventory.Tools) == 0 || len(inventory.Tools) > mcpbridge.MaxInventoryTools {
		return nil, mcpchannel.ErrClient
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, mcpchannel.ErrClient
	}
	tools := make([]mcp.Tool, 0, len(inventory.Tools))
	seen := map[string]bool{}
	for _, item := range inventory.Tools {
		encoded, err := json.Marshal(item.Schema)
		if err != nil || len(encoded) > mcpbridge.MaxSchemaBytes || item.Name == "" || len(item.Name) > 64 || len(item.Description) > mcpbridge.MaxListedDescription || !remoteMCPToolName(item.Name) || item.Schema == nil || item.Schema["type"] != "object" || seen[item.Name] {
			return nil, mcpchannel.ErrClient
		}
		seen[item.Name] = true
		tools = append(tools, mcp.Tool{Name: item.Name, Description: item.Description, InputSchema: item.Schema})
	}
	return tools, nil
}

var remoteMCPToolPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func remoteMCPToolName(name string) bool { return remoteMCPToolPattern.MatchString(name) }

// methodNotFoundWire is decoded to create a method-not-found response.
var methodNotFoundWire = []byte(`{"jsonrpc":"2.0","id":0,"error":{"code":-32601,"message":"method not found"}}`)

const mcpProtocolVersionMetaKey = "io.modelcontextprotocol/protocolVersion"

// refuseUnsupported keeps the SDK surface to supportedMCPMethod without ending
// the session: unsupported calls are answered and notifications are dropped.
// Per-request protocol metadata is checked before the method surface so the SDK
// cannot silently negotiate or accept a version this transport does not serve.
// An inbound response stays fatal: the bridge sends the client no requests.
func (c *mcpStdioConnection) refuseUnsupported(ctx context.Context, messages []jsonrpc.Message) ([]jsonrpc.Message, error) {
	admitted := make([]jsonrpc.Message, 0, len(messages))
	for _, message := range messages {
		request, ok := message.(*jsonrpc.Request)
		if !ok {
			return nil, errMCPStdioUnsupportedMethod
		}

		version, present, valid := requestMCPProtocolVersion(request.Params)
		if present && !valid {
			if !request.ID.IsValid() {
				continue
			}
			if err := c.writeRequestError(ctx, request.ID, jsonrpc.CodeInvalidParams, "Invalid params", nil); err != nil {
				return nil, err
			}
			continue
		}
		if present && !supportedMCPProtocol(version) {
			if !request.ID.IsValid() {
				continue
			}
			data, err := json.Marshal(struct {
				Supported []string `json:"supported"`
				Requested string   `json:"requested"`
			}{Supported: supportedMCPProtocols(), Requested: version})
			if err != nil {
				return nil, err
			}
			if err := c.writeRequestError(ctx, request.ID, -32022, "Unsupported protocol version", data); err != nil {
				return nil, err
			}
			continue
		}

		if request.Method == "subscriptions/listen" && (!present || version < mcpProtocol20260728) {
			if !request.ID.IsValid() {
				continue
			}
			refusal, err := methodNotFound(request.ID)
			if err != nil {
				return nil, err
			}
			if err := c.Write(ctx, refusal); err != nil {
				return nil, err
			}
			continue
		}
		if taskMethod(request.Method) && (!present || version < mcpProtocol20260728) {
			if !request.ID.IsValid() {
				continue
			}
			refusal, err := methodNotFound(request.ID)
			if err != nil {
				return nil, err
			}
			if err := c.Write(ctx, refusal); err != nil {
				return nil, err
			}
			continue
		}
		if supportedMCPMethod(request.Method) {
			admitted = append(admitted, request)
			continue
		}
		if !request.ID.IsValid() {
			continue
		}
		refusal, err := methodNotFound(request.ID)
		if err != nil {
			return nil, err
		}
		if err := c.Write(ctx, refusal); err != nil {
			return nil, err
		}
	}
	return admitted, nil
}

// requestMCPProtocolVersion extracts only the protocol version from _meta.
// Malformed parameter envelopes are left for the SDK to validate; a present
// protocolVersion value that is not a JSON string is reported as invalid params.
func requestMCPProtocolVersion(params json.RawMessage) (version string, present, valid bool) {
	var object map[string]json.RawMessage
	if json.Unmarshal(params, &object) != nil || object == nil {
		return "", false, true
	}
	metaRaw, ok := object["_meta"]
	if !ok {
		return "", false, true
	}
	var meta map[string]json.RawMessage
	if json.Unmarshal(metaRaw, &meta) != nil || meta == nil {
		return "", false, true
	}
	versionRaw, ok := meta[mcpProtocolVersionMetaKey]
	if !ok {
		return "", false, true
	}
	var decoded any
	if json.Unmarshal(versionRaw, &decoded) != nil {
		return "", true, false
	}
	version, ok = decoded.(string)
	if !ok {
		return "", true, false
	}
	return version, true, true
}

func (c *mcpStdioConnection) writeRequestError(ctx context.Context, id jsonrpc.ID, code int64, message string, data json.RawMessage) error {
	return c.Write(ctx, &jsonrpc.Response{
		ID:    id,
		Error: &jsonrpc.Error{Code: code, Message: message, Data: data},
	})
}

func methodNotFound(id jsonrpc.ID) (*jsonrpc.Response, error) {
	message, err := jsonrpc.DecodeMessage(methodNotFoundWire)
	if err != nil {
		return nil, err
	}
	response, ok := message.(*jsonrpc.Response)
	if !ok {
		return nil, errMCPStdioInvalidMessage
	}
	response.ID = id
	return response, nil
}

// follow applies the connections the owner attaches and detaches while the
// session runs; the server then tells the client that its tool list changed.
func (r *remoteMCPRegistration) follow(ctx context.Context, control mcpchannel.Descriptor, server *mcp.Server) {
	operation, cancel := context.WithTimeout(ctx, mcpchannel.ExchangeBudget)
	client, err := mcpchannel.Connect(operation, control)
	cancel()
	if err != nil || client == nil || !r.retain(client) {
		return
	}
	var seen uint64
	// A channel is one use; its session id tells whether it was taken.
	taken, tried := map[string]bool{}, map[string]bool{}
	for ctx.Err() == nil {
		input, err := json.Marshal(mcpchannel.ChangesInput{Seen: seen})
		if err != nil {
			return
		}
		data, err := client.Call(ctx, mcpchannel.ChangesTool, input)
		var state mcpchannel.Changes
		if err != nil || json.Unmarshal(data, &state) != nil {
			if ctx.Err() == nil {
				fmt.Fprintln(os.Stderr, "Changes of the remote MCP connections no longer reach this session.")
			}
			return
		}
		// Retired first: a connection attached again has the same tool names.
		r.retire(server, state.Active)
		var added []remoteInventory
		for _, descriptor := range state.Added {
			if taken[descriptor.Session] {
				continue
			}
			inventory := r.fetch(ctx, descriptor)
			// One that was not connected is still free and is tried again, silently.
			taken[descriptor.Session] = inventory.channel != nil
			if taken[descriptor.Session] || !tried[descriptor.Session] {
				added = append(added, inventory)
			}
			tried[descriptor.Session] = true
		}
		if ctx.Err() == nil {
			r.add(server, added)
			r.renew(ctx, server, state.Renewed)
		}
		seen = state.Generation
	}
}

// retire drops every channel whose ordinal is not active, with its tools.
func (r *remoteMCPRegistration) retire(server *mcp.Server, active []int) {
	for ordinal, channel := range r.channels {
		if slices.Contains(active, ordinal) {
			continue
		}
		var names []string
		r.mu.Lock()
		for name, owner := range r.tools {
			if owner == channel {
				names = append(names, name)
				delete(r.tools, name)
			}
		}
		r.mu.Unlock()
		if len(names) != 0 {
			server.RemoveTools(names...)
		}
		channel.client.Close()
		delete(r.channels, ordinal)
	}
}
