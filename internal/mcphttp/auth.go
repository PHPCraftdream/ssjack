package mcphttp

import (
	"context"
	"encoding/base64"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/mcpflow"
	"github.com/PHPCraftdream/ssjack/internal/outputguard"
)

// Upstream is a private HTTP capability, not a stored preference or local grant.
type Upstream struct {
	mu       sync.Mutex
	policy   *endpointPolicy
	material *headerMaterial
	flow     *mcpflow.Transport
	taken    bool
}

func NewUpstream(ctx context.Context, endpoint string, account mcpdirectory.Account) (*Upstream, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrTransport
	}
	policy, err := newEndpointPolicy(endpoint)
	if err != nil {
		return nil, ErrTransport
	}
	return newUpstream(ctx, policy, account, policy.transport())
}

func newUpstream(ctx context.Context, policy *endpointPolicy, account mcpdirectory.Account, base http.RoundTripper) (*Upstream, error) {
	if policy == nil || policy.endpoint == "" {
		return nil, ErrTransport
	}
	material, err := newHeaderMaterial(account)
	if err != nil {
		return nil, ErrTransport
	}
	if len(material.headers) != 0 && http2DebugEnabled(os.Getenv("GODEBUG")) {
		material.close()
		return nil, ErrTransport
	}
	flow, err := mcpflow.New(ctx, base, func(request *http.Request) (*http.Request, error) { return material.request(policy, request) }, material.close)
	if err != nil {
		material.close()
		return nil, ErrTransport
	}
	return &Upstream{policy: policy, material: material, flow: flow}, nil
}

// http2DebugEnabled reports a GODEBUG under which net/http logs request headers.
// The HTTP/2 code matches by substring, so a later http2debug=0 does not help.
func http2DebugEnabled(godebug string) bool {
	return strings.Contains(godebug, "http2debug=1") || strings.Contains(godebug, "http2debug=2")
}

// Take returns one lazy SDK transport with retries explicitly disabled.
func (u *Upstream) Take() (*mcp.StreamableClientTransport, error) {
	if u == nil {
		return nil, ErrTransport
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.taken || u.flow == nil || !u.flow.Available() {
		return nil, ErrTransport
	}
	u.taken = true
	return &mcp.StreamableClientTransport{Endpoint: u.policy.endpoint, MaxRetries: -1, HTTPClient: &http.Client{Transport: u.flow, CheckRedirect: rejectRedirect}}, nil
}

func (u *Upstream) OutputGuard() (*outputguard.Snapshot, error) {
	if u == nil || u.flow == nil || !u.flow.Available() {
		return nil, ErrTransport
	}
	return u.material.outputGuard()
}

func (u *Upstream) Close(ctx context.Context) error {
	if u == nil || u.flow == nil || u.flow.Close(ctx) != nil {
		return ErrTransport
	}
	return nil
}

type credentialHeader struct {
	name  string
	value []byte
}

type headerMaterial struct {
	mu      sync.Mutex
	headers []credentialHeader
	guard   *outputguard.Snapshot
	closed  bool
}

func newHeaderMaterial(account mcpdirectory.Account) (*headerMaterial, error) {
	if !account.Enabled || mcpdirectory.ValidateAccount(account) != nil {
		return nil, ErrTransport
	}
	material := &headerMaterial{}
	literals := make([][]byte, 0, 7)
	var secrets [][]byte
	if len(account.Auth.Secret) != 0 {
		literals = append(literals, account.Auth.Secret)
		secrets = append(secrets, account.Auth.Secret)
	}
	var authorization []byte
	var wrapped [][]byte
	switch account.Auth.Kind {
	case "bearer":
		authorization = append([]byte("Bearer "), account.Auth.Secret...)
	case "basic":
		joined := append([]byte(account.Auth.Username+":"), account.Auth.Secret...)
		authorization = base64.StdEncoding.AppendEncode([]byte("Basic "), joined)
		clear(joined)
	}
	if len(authorization) != 0 {
		material.headers = append(material.headers, credentialHeader{"Authorization", authorization})
		literals = append(literals, authorization)
		if account.Auth.Kind == "basic" {
			// "Basic " is 6 bytes, so the component's forms cover the whole value's.
			literals = append(literals, authorization[len("Basic "):])
			secrets = append(secrets, authorization[len("Basic "):])
		} else {
			wrapped = append(wrapped, authorization)
		}
	}
	for _, header := range account.Headers {
		value := append([]byte(nil), header.Value...)
		material.headers = append(material.headers, credentialHeader{header.Name, value})
		literals = append(literals, value)
		secrets = append(secrets, value)
	}
	// Exceeding any guard bound refuses the upstream; forms are never dropped.
	patterns := echoForms(literals, secrets, wrapped)
	guard, err := outputguard.New(patterns)
	for _, pattern := range patterns {
		clear(pattern)
	}
	if err != nil {
		material.close()
		return nil, ErrTransport
	}
	material.guard = guard
	return material, nil
}

// request prepares private network input, never a model-visible header getter.
func (m *headerMaterial) request(policy *endpointPolicy, request *http.Request) (*http.Request, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.guard == nil || !policy.requestAllowed(request) {
		return nil, ErrTransport
	}
	for name := range request.Header {
		if strings.EqualFold(name, "Authorization") || strings.EqualFold(name, "Proxy-Authorization") || strings.EqualFold(name, "Cookie") {
			return nil, ErrTransport
		}
		for _, header := range m.headers {
			if strings.EqualFold(name, header.name) {
				return nil, ErrTransport
			}
		}
	}
	owned := request.Clone(request.Context())
	if owned.Header == nil {
		owned.Header = make(http.Header)
	}
	for _, header := range m.headers {
		owned.Header.Set(header.name, string(header.value))
	}
	return owned, nil
}

func (m *headerMaterial) outputGuard() (*outputguard.Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.guard == nil {
		return nil, ErrTransport
	}
	return m.guard, nil
}

func (m *headerMaterial) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return
	}
	m.closed = true
	for index := range m.headers {
		clear(m.headers[index].value)
		m.headers[index].value = nil
	}
	m.headers, m.guard = nil, nil
}
