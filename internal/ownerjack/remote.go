package ownerjack

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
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
		Encryption: client.Encryption(mcpdirectory.EncryptionMode(binding.Encryption)),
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
	switch e.Code {
	case "":
		return "the server refused the request"
	case jack.CodeEncryptionRequired:
		return "the server accepts only encrypted requests, but encryption is off for this key; see ssjack help jack encryption"
	}
	return "the server refused the request: " + e.Code
}

var (
	// ErrUnknownKey: an unsigned 401 is the answer to an unregistered key, but
	// anyone holding the port could send it, so it proves nothing else.
	ErrUnknownKey = errors.New("the server did not accept the key; it may be unregistered, expired or revoked, or the audience is wrong")
	// ErrNoEncryption follows a signed answer of the server.
	ErrNoEncryption  = errors.New("the server does not offer encryption, but this key requires it; the request was not sent")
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
	var local *jack.Error
	switch {
	case errors.As(err, &local) && local.Code == jack.CodeEncryptionUnavailable:
		return ErrNoEncryption
	case errors.As(err, &local) && local.Code == jack.CodeSessionLimitExceeded:
		return RefusedError{Code: local.Code}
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

// ErrNativeTool: the jack.* tools have commands of their own.
var ErrNativeTool = errors.New("jack.* tools cannot be called this way; use the ssjack jack commands")

// ReplyError is an error the application behind the server answered with.
type ReplyError struct{ Message string }

func (ReplyError) Error() string { return "the server answered with an error" }

func nativeTool(name string) bool { return strings.HasPrefix(name, "jack.") }

// ApplicationTools lists the tools of the application behind the server.
func (r *Remote) ApplicationTools(ctx context.Context) ([]json.RawMessage, error) {
	tools, params := []json.RawMessage{}, map[string]any{}
	for range 16 {
		var page struct {
			Tools []json.RawMessage `json:"tools"`
			Next  string            `json:"nextCursor"`
		}
		if err := r.ask(ctx, "tools/list", params, &page); err != nil {
			return nil, err
		}
		for _, tool := range page.Tools {
			var entry struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(tool, &entry) != nil || entry.Name == "" {
				return nil, errAnswer
			}
			if !nativeTool(entry.Name) {
				tools = append(tools, tool)
			}
		}
		if page.Next == "" {
			return tools, nil
		}
		params["cursor"] = page.Next
	}
	return nil, errAnswer
}

// RunTool calls one application tool once and returns its MCP result.
func (r *Remote) RunTool(ctx context.Context, name string, arguments json.RawMessage) (json.RawMessage, error) {
	if nativeTool(name) {
		return nil, ErrNativeTool
	}
	var result json.RawMessage
	err := r.ask(ctx, "tools/call", map[string]any{"name": name, "arguments": arguments}, &result)
	return result, err
}

var errAnswer = errors.New("the server's answer is not valid MCP")

func (r *Remote) ask(ctx context.Context, method string, params map[string]any, out any) error {
	raw, err := r.Call(ctx, method, params)
	if err != nil {
		return r.Explain(err)
	}
	var reply struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    any    `json:"code"` // a number from MCP, a name from mcp-jack
			Message string `json:"message"`
		} `json:"error"`
	}
	switch {
	case json.Unmarshal(raw, &reply) != nil || (reply.Error == nil) == (len(reply.Result) == 0):
		return errAnswer
	case reply.Error != nil:
		if code, refused := reply.Error.Code.(string); refused {
			if !errorCode.MatchString(code) {
				code = ""
			}
			return RefusedError{Code: code}
		}
		return ReplyError{Message: reply.Error.Message}
	case json.Unmarshal(reply.Result, out) != nil:
		return errAnswer
	}
	return nil
}
