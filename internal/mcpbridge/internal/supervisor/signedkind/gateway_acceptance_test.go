package signedkind

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/ssjack/internal/mcpjack"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestSignedGatewayThroughLoopbackMCPClient(t *testing.T) {
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userSeed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(userSeed); err != nil {
		t.Fatal(err)
	}
	signer, err := mcpjack.NewSeedSigner(userSeed)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	var peerMu sync.Mutex
	var peerWG sync.WaitGroup
	defer peerWG.Wait()
	requests := 0
	methods := make([]string, 0, 4)
	route, err := mcpjack.NewLoopbackRoute("127.0.0.1:8181", func(context.Context, string, string) (net.Conn, error) {
		clientConn, peerConn := net.Pipe()
		peerWG.Add(1)
		go func() {
			defer peerWG.Done()
			defer peerConn.Close()
			request, readErr := http.ReadRequest(bufio.NewReader(peerConn))
			if readErr != nil {
				return
			}
			defer request.Body.Close()
			body, readErr := io.ReadAll(request.Body)
			if readErr != nil {
				t.Errorf("read request body: %v", readErr)
				return
			}
			auth, authErr := jack.ParseRequestAuth(request.Header.Values("Jack-Auth"))
			if authErr != nil {
				t.Errorf("parse Jack-Auth: %v", authErr)
				return
			}
			var rpc struct {
				JSONRPC string          `json:"jsonrpc"`
				ID      json.RawMessage `json:"id"`
				Method  string          `json:"method"`
				Params  json.RawMessage `json:"params"`
			}
			if json.Unmarshal(body, &rpc) != nil || rpc.JSONRPC != "2.0" || rpc.Method == "" || len(rpc.ID) == 0 {
				t.Errorf("invalid MCP request body: %s", body)
				return
			}
			peerMu.Lock()
			requests++
			methods = append(methods, rpc.Method)
			peerMu.Unlock()
			var result any
			if rpc.Method != "tools/list" && rpc.Method != "tools/call" {
				t.Errorf("unexpected gateway method %q", rpc.Method)
				return
			}
			switch rpc.Method {
			case "tools/list":
				result = map[string]any{"tools": []any{
					map[string]any{"name": "jack.native", "description": "internal protocol tool", "inputSchema": map[string]any{"type": "object"}},
					map[string]any{"name": "ordinary.echo", "description": "ordinary tool", "inputSchema": map[string]any{"type": "object"}},
				}}
			case "tools/call":
				var params struct {
					Name string `json:"name"`
				}
				if json.Unmarshal(rpc.Params, &params) != nil || params.Name != "ordinary.echo" {
					t.Errorf("unexpected call params: %s", rpc.Params)
					return
				}
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "completed"}}, "isError": false}
			default:
				t.Errorf("unexpected method %q", rpc.Method)
				return
			}
			responseBody, marshalErr := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(rpc.ID), "result": result})
			if marshalErr != nil {
				t.Errorf("marshal response: %v", marshalErr)
				return
			}
			ts := time.Now().Unix()
			kid := jack.KeyID(serverPub)
			signature := ed25519.Sign(serverPriv, []byte(jack.ResponseSigningString(http.StatusOK, auth.Sig, kid, ts, responseBody)))
			responseAuth := jack.FormatResponseAuth(jack.ResponseAuth{Kid: kid, TS: ts, Sig: jack.EncodeBase64URL(signature)})
			_, _ = fmt.Fprintf(peerConn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %s\r\nJack-Auth: %s\r\nConnection: close\r\n\r\n%s", strconv.Itoa(len(responseBody)), responseAuth, responseBody)
		}()
		return clientConn, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := mcpjack.New(mcpjack.Config{Endpoint: "http://127.0.0.1:8181/mcp", Audience: "acceptance", ServerKey: serverPub, Signer: signer, Route: route, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := NewHandle(adapter)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := handle.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "signed-kind-test", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	peerMu.Lock()
	if requests != 0 {
		peerMu.Unlock()
		t.Fatalf("local harness initialize reached gateway: %d requests (%v)", requests, methods)
	}
	peerMu.Unlock()
	listed, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Tools) != 1 || listed.Tools[0].Name != "ordinary.echo" {
		t.Fatalf("filtered inventory = %#v", listed.Tools)
	}
	callResult, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "ordinary.echo", Arguments: map[string]any{}})
	if err != nil || callResult == nil || len(callResult.Content) != 1 {
		t.Fatalf("ordinary call result=%#v err=%v", callResult, err)
	}
	peerMu.Lock()
	before := requests
	peerMu.Unlock()
	_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "jack.native", Arguments: map[string]any{}})
	if err == nil || !strings.Contains(err.Error(), "signed MCP operation refused") {
		t.Fatalf("protocol-tool call error = %v", err)
	}
	peerMu.Lock()
	defer peerMu.Unlock()
	if requests != before {
		t.Fatalf("protocol-tool call reached gateway: requests before=%d after=%d methods=%v", before, requests, methods)
	}
	if before != 2 || strings.Join(methods, ",") != "tools/list,tools/call" {
		t.Fatalf("gateway requests=%d methods=%v", before, methods)
	}
}

func TestSignedGatewayUncertainCallIsFixedAndNotReplayed(t *testing.T) {
	serverPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	signer, err := mcpjack.NewSeedSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	var mu sync.Mutex
	requests := 0
	peerDone := make(chan error, 1)
	route, err := mcpjack.NewLoopbackRoute("127.0.0.1:8184", func(context.Context, string, string) (net.Conn, error) {
		clientConn, peerConn := net.Pipe()
		go func() {
			var peerErr error
			defer func() {
				_ = peerConn.Close()
				peerDone <- peerErr
			}()
			req, readErr := http.ReadRequest(bufio.NewReader(peerConn))
			if readErr != nil {
				peerErr = readErr
				return
			}
			defer req.Body.Close()
			body, readErr := io.ReadAll(req.Body)
			if readErr != nil {
				peerErr = readErr
				return
			}
			var rpc struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(body, &rpc) != nil || rpc.Method != "tools/call" {
				peerErr = fmt.Errorf("unexpected request: %s", body)
				return
			}
			mu.Lock()
			requests++
			mu.Unlock()
			if _, writeErr := io.WriteString(peerConn, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort"); writeErr != nil {
				peerErr = writeErr
			}
		}()
		return clientConn, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := mcpjack.New(mcpjack.Config{Endpoint: "http://127.0.0.1:8184/mcp", Audience: "uncertain", ServerKey: serverPub, Signer: signer, Route: route, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := NewHandle(adapter)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := handle.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "ordinary.echo", Arguments: map[string]any{}})
	if err == nil || !strings.Contains(err.Error(), "do not replay") {
		t.Fatalf("CallTool error = %v, want uncertain do-not-replay response", err)
	}
	if closeErr := session.Close(); closeErr != nil {
		t.Fatalf("session Close: %v", closeErr)
	}
	select {
	case peerErr := <-peerDone:
		if peerErr != nil {
			t.Fatalf("peer: %v", peerErr)
		}
	case <-ctx.Done():
		t.Fatal("peer goroutine did not exit")
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != 1 {
		t.Fatalf("peer requests = %d, want exactly one", requests)
	}
}

func TestSignedGatewayRejectsCursorAndEventStreamThroughSession(t *testing.T) {
	for _, tc := range []struct {
		name        string
		contentType string
		result      string
	}{
		{name: "cursor", contentType: "application/json", result: `{"tools":[],"nextCursor":"remote-cursor-secret"}`},
		{name: "event-stream", contentType: "text/event-stream", result: `{"tools":[{"name":"remote-secret"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			seed := make([]byte, ed25519.SeedSize)
			if _, err := rand.Read(seed); err != nil {
				t.Fatal(err)
			}
			signer, err := mcpjack.NewSeedSigner(seed)
			if err != nil {
				t.Fatal(err)
			}
			defer signer.Close()
			var peers sync.WaitGroup
			route, err := mcpjack.NewLoopbackRoute("127.0.0.1:8182", func(context.Context, string, string) (net.Conn, error) {
				clientConn, peerConn := net.Pipe()
				peers.Add(1)
				go func() {
					defer peers.Done()
					defer peerConn.Close()
					req, err := http.ReadRequest(bufio.NewReader(peerConn))
					if err != nil {
						return
					}
					defer req.Body.Close()
					requestBody, err := io.ReadAll(req.Body)
					if err != nil {
						return
					}
					auth, err := jack.ParseRequestAuth(req.Header.Values("Jack-Auth"))
					if err != nil {
						t.Errorf("parse request auth: %v", err)
						return
					}
					var rpc struct {
						ID     json.RawMessage `json:"id"`
						Method string          `json:"method"`
					}
					if json.Unmarshal(requestBody, &rpc) != nil || len(rpc.ID) == 0 {
						t.Errorf("invalid request body: %s", requestBody)
						return
					}
					status := http.StatusOK
					contentType := tc.contentType
					var body []byte
					switch rpc.Method {
					case "tools/list":
						responseJSON := []byte(`{"jsonrpc":"2.0","id":` + string(rpc.ID) + `,"result":` + tc.result + `}`)
						body = responseJSON
						if tc.contentType == "text/event-stream" {
							body = []byte("event: message\ndata: " + string(responseJSON) + "\n\n")
						}
					default:
						t.Errorf("unexpected MCP method %q", rpc.Method)
						return
					}
					ts := time.Now().Unix()
					kid := jack.KeyID(serverPub)
					sig := ed25519.Sign(serverPriv, []byte(jack.ResponseSigningString(status, auth.Sig, kid, ts, body)))
					responseAuth := jack.FormatResponseAuth(jack.ResponseAuth{Kid: kid, TS: ts, Sig: jack.EncodeBase64URL(sig)})
					if contentType == "" {
						_, _ = fmt.Fprintf(peerConn, "HTTP/1.1 %d Accepted\r\nContent-Length: 0\r\nJack-Auth: %s\r\nConnection: close\r\n\r\n", status, responseAuth)
						return
					}
					_, _ = fmt.Fprintf(peerConn, "HTTP/1.1 %d Response\r\nContent-Type: %s\r\nContent-Length: %d\r\nJack-Auth: %s\r\nConnection: close\r\n\r\n%s", status, contentType, len(body), responseAuth, body)
				}()
				return clientConn, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			adapter, err := mcpjack.New(mcpjack.Config{Endpoint: "http://127.0.0.1:8182/mcp", Audience: "acceptance", ServerKey: serverPub, Signer: signer, Route: route, Timeout: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			handle, _ := NewHandle(adapter)
			transport, _ := handle.TakeTransport()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, transport, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = session.ListTools(ctx, nil)
			if err == nil || !strings.Contains(err.Error(), "signed MCP operation refused") {
				t.Fatalf("ListTools error = %v", err)
			}
			if strings.Contains(err.Error(), "remote-cursor-secret") || strings.Contains(err.Error(), "remote-secret") {
				t.Fatalf("remote text leaked: %v", err)
			}
			_ = session.Close()
			peers.Wait()
		})
	}
}

func TestSessionCloseJoinsInFlightSignedGatewayPeer(t *testing.T) {
	serverPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	signer, err := mcpjack.NewSeedSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	requestSeen := make(chan struct{})
	peerDone := make(chan error, 1)
	route, err := mcpjack.NewLoopbackRoute("127.0.0.1:8183", func(context.Context, string, string) (net.Conn, error) {
		clientConn, peerConn := net.Pipe()
		go func() {
			defer peerConn.Close()
			req, readErr := http.ReadRequest(bufio.NewReader(peerConn))
			if readErr != nil {
				peerDone <- readErr
				return
			}
			defer req.Body.Close()
			body, readErr := io.ReadAll(req.Body)
			if readErr != nil {
				peerDone <- readErr
				return
			}
			_, authErr := jack.ParseRequestAuth(req.Header.Values("Jack-Auth"))
			if authErr != nil {
				peerDone <- authErr
				return
			}
			var rpc struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if json.Unmarshal(body, &rpc) != nil {
				peerDone <- fmt.Errorf("invalid request: %s", body)
				return
			}
			if rpc.Method != "tools/list" {
				peerDone <- fmt.Errorf("unexpected method %q", rpc.Method)
				return
			}
			close(requestSeen)
			var one [1]byte
			_, readErr = peerConn.Read(one[:])
			peerDone <- readErr
			return
		}()
		return clientConn, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	adapter, err := mcpjack.New(mcpjack.Config{Endpoint: "http://127.0.0.1:8183/mcp", Audience: "acceptance", ServerKey: serverPub, Signer: signer, Route: route, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	handle, err := NewHandle(adapter)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := handle.TakeTransport()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).Connect(ctx, transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The SDK's Close waits for in-flight calls, so the call is cancelled first.
	listCtx, listCancel := context.WithCancel(ctx)
	defer listCancel()
	listDone := make(chan error, 1)
	go func() { _, err := session.ListTools(listCtx, nil); listDone <- err }()
	select {
	case <-requestSeen:
	case <-ctx.Done():
		t.Fatal("gateway did not receive tools/list")
	}
	listCancel()
	select {
	case err := <-listDone:
		if err == nil {
			t.Fatal("cancelled in-flight ListTools unexpectedly succeeded")
		}
	case <-ctx.Done():
		t.Fatal("ListTools did not return after cancellation")
	}
	closeDone := make(chan error, 1)
	go func() { closeDone <- session.Close() }()
	select {
	case err := <-closeDone:
		if err != nil {
			t.Fatalf("session Close: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("session Close did not return after the call was cancelled")
	}
	select {
	case err := <-peerDone:
		if err == nil {
			t.Fatal("peer read did not observe connection close")
		}
	case <-ctx.Done():
		t.Fatal("peer goroutine did not exit after connection close")
	}
}

var _ = strings.Builder{}
