package ownerjack

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"time"

	"github.com/PHPCraftdream/mcp-jack/client"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
)

// ErrNoRoute means that no connection was made and nothing was sent.
var ErrNoRoute = errors.New("the mcp-jack server could not be reached; nothing was sent")

const remoteTimeout = 30 * time.Second

// Remote is a signed connection to one mcp-jack server for owner commands. It
// can call the jack.* tools, which the model-facing adapter refuses.
type Remote struct {
	*client.Client
	route *routeState
	close func()
}

// Connect opens the route of the binding. The binding's seed is not
// used; signer stays owned by the caller.
func Connect(ctx context.Context, provider SSHProvider, binding mcpdirectory.JackBinding, signer client.Signer) (*Remote, error) {
	if ctx == nil || signer == nil {
		return nil, ErrNoRoute
	}
	route, closeRoute, err := openRoute(ctx, provider, binding, remoteTimeout)
	if err != nil {
		return nil, err
	}
	r := &Remote{route: &routeState{next: route}, close: closeRoute}
	r.Client, err = client.NewClient(client.Config{
		BaseURL: binding.Endpoint(), Aud: binding.Audience, ServerKey: append([]byte(nil), binding.ServerKey...),
		Signer: signer, HTTP: &http.Client{Transport: r.route, Timeout: remoteTimeout}, Era: client.EraLegacy,
	})
	if err != nil {
		closeRoute()
		return nil, errors.New("the mcp-jack connection settings are invalid")
	}
	return r, nil
}

func (r *Remote) Close() { r.close() }

var errorCode = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// RefusedError is a refusal signed by the pinned server: nothing was changed.
type RefusedError struct{ Code string }

func (e RefusedError) Error() string {
	if e.Code == "" {
		return "the server refused the request"
	}
	return "the server refused the request: " + e.Code
}

var (
	// ErrUnknownKey: an unsigned 401 is the answer to an unregistered key, but
	// anyone holding the port could send it, so it proves nothing else.
	ErrUnknownKey    = errors.New("the server did not accept the key; it may be unregistered, expired or revoked, or the audience is wrong")
	ErrUnknownResult = errors.New("the result is unknown; look at the server's state before you repeat the command")
)

// Explain replaces an SDK error with a fixed one without text from the network.
func (r *Remote) Explain(err error) error {
	if err == nil {
		return nil
	}
	var refused *client.HTTPError
	var tool *client.ToolError
	var rpc *client.RPCError
	var unknown *client.UnauthenticatedResponseError
	switch {
	case errors.As(err, &refused):
		if errorCode.MatchString(refused.Code) {
			return RefusedError{Code: refused.Code}
		}
		return RefusedError{}
	case errors.As(err, &tool), errors.As(err, &rpc):
		return RefusedError{}
	case errors.As(err, &unknown):
		return ErrUnknownKey
	case !r.route.dispatched():
		return ErrNoRoute
	}
	return ErrUnknownResult
}
