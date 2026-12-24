package sessionchoice_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/agent"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/sessionchoice"
	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/startup"
	"github.com/PHPCraftdream/ssjack/internal/remote"
	"github.com/PHPCraftdream/ssjack/internal/sshproxy"
	"github.com/PHPCraftdream/ssjack/internal/startupsecret"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

const sshPassword = "synthetic SSH password"

// echoServer answers every command with its name and the command.
type echoServer struct {
	name     string
	address  string
	hostKey  ssh.PublicKey
	mu       sync.Mutex
	commands []string
}

func startEcho(t *testing.T, name string) *echoServer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if string(password) != sshPassword {
			return nil, fmt.Errorf("denied")
		}
		return nil, nil
	}}
	config.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &echoServer{name: name, address: listener.Addr().String(), hostKey: host.PublicKey()}
	var wait sync.WaitGroup
	wait.Go(func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wait.Go(func() { s.serve(conn, config) })
		}
	})
	t.Cleanup(func() { _ = listener.Close(); wait.Wait() })
	return s
}

func (s *echoServer) serve(conn net.Conn, config *ssh.ServerConfig) {
	defer conn.Close()
	_, channels, requests, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for request := range channels {
		channel, requests, err := request.Accept()
		if err != nil {
			return
		}
		for r := range requests {
			var exec struct{ Command string }
			ok := r.Type == "exec" && ssh.Unmarshal(r.Payload, &exec) == nil
			_ = r.Reply(ok, nil)
			if !ok {
				continue
			}
			s.mu.Lock()
			s.commands = append(s.commands, exec.Command)
			s.mu.Unlock()
			_, _ = io.WriteString(channel, s.name+" got: "+exec.Command)
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			_ = channel.Close()
		}
	}
}

func (s *echoServer) last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.commands) == 0 {
		return ""
	}
	return s.commands[len(s.commands)-1]
}

// TestVaultSessionChoiceFullProfile starts a session from an encrypted database
// with the choice of the last one: two SSH accounts of three and one secret of
// two.
func TestVaultSessionChoiceFullProfile(t *testing.T) {
	if os.Getenv("SSJACK_TEST_FULL_KDF") != "1" {
		t.Skip("production KDF runs only in GitHub CI")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	v := vault.NewDirectory()
	defer v.Close()
	servers, ids := map[string]*echoServer{}, map[string]string{}
	for _, name := range []string{"box", "nas", "unused"} {
		servers[name] = startEcho(t, name)
		id, err := v.AddServer(name, "deploy", vault.Target{Address: servers[name].address, User: "deploy", Password: []byte(sshPassword),
			HostKeys: []string{string(ssh.MarshalAuthorizedKey(servers[name].hostKey))}, Usage: "agent"})
		must(err)
		ids[name] = id
	}
	// The account behind a proxy takes another way to its server.
	must(v.SetServerProxy(ids["nas"], &sshproxy.Config{Type: "http", Address: startProxy(t)}))
	const chosen, other = "synthetic chosen value", "synthetic other value"
	for name, value := range map[string]string{"CHOSEN": chosen, "OTHER": other} {
		id, err := v.SetSecret("", name, "", []byte(value))
		must(err)
		ids[name] = id
	}
	offer := sessionchoice.New(v, sessionchoice.Options{})
	offerChoice(t, v, offer, "box/deploy", "nas/deploy", "CHOSEN")

	path := filepath.Join(t.TempDir(), "session.ktav")
	const password = "synthetic session choice password"
	must(vault.CreateWithRecords(ctx, path, v, []byte(password)))
	source := startupsecret.New(password, true)
	defer source.Close()
	credentials, err := agent.Load(startup.WithInput(ctx, source), path, "")
	if credentials != nil {
		defer func() {
			code, result := 0, error(nil)
			credentials.Finish(&code, &result)
			if code != 0 || result != nil {
				t.Errorf("finish: %d %v", code, result)
			}
		}()
	}
	must(err)
	if !slices.Equal(credentials.Targets(), []string{"box/deploy", "nas/deploy"}) {
		t.Fatalf("targets %v", credentials.Targets())
	}
	keys, err := credentials.SecretKeys()
	if err != nil || len(keys.Keys) != 1 || keys.Keys[0].Name != "CHOSEN" {
		t.Errorf("keys %+v, %v", keys, err)
	}
	jobs := credentials.Manager(ctx, credentials.Targets(), credentials.Guard(), false)
	defer jobs.Close()
	run := func(target string) string {
		t.Helper()
		started, err := jobs.Start(remote.StartInput{Target: target, Command: "use {{CHOSEN}} and {{OTHER}}", TimeoutSeconds: 30})
		must(err)
		for {
			out, err := jobs.Read(remote.ReadInput{JobID: started.JobID, WaitSeconds: 1})
			must(err)
			if out.Done {
				if out.Error != "" {
					t.Fatalf("%s: %s", target, out.Error)
				}
				return string(out.Stdout)
			}
		}
	}
	for _, name := range []string{"box", "nas"} {
		out := run(name + "/deploy")
		if servers[name].last() != "use "+chosen+" and {{OTHER}}" {
			t.Errorf("%s received %q", name, servers[name].last())
		}
		if !strings.HasPrefix(out, name+" got: use ") || strings.Contains(out, chosen) || !strings.Contains(out, "{{OTHER}}") {
			t.Errorf("%s: output %q", name, out)
		}
	}
	for _, target := range []string{"unused/deploy", "box", ""} {
		if _, err := jobs.Start(remote.StartInput{Target: target, Command: "true"}); err == nil {
			t.Errorf("a command ran on %q", target)
		}
	}
	if servers["unused"].last() != "" {
		t.Error("the account that was not chosen was used")
	}
	credentials.AllowSecret(ids["OTHER"])
	run("box/deploy")
	if servers["box"].last() != "use "+chosen+" and "+other {
		t.Errorf("after the import: %q", servers["box"].last())
	}
}

// offerChoice stores the choice of the named entries as the last one.
func offerChoice(t *testing.T, v *vault.Vault, offer *sessionchoice.Offer, names ...string) {
	t.Helper()
	model, err := offer.Model()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		sessionchoice.Press(model, name)
	}
	chosen, _ := sessionchoice.Confirm(model)
	choice, ok := offer.Apply(chosen)
	if !ok || len(choice.SSH) != 2 || len(choice.Secrets) != 1 {
		t.Fatalf("choice %+v", choice)
	}
	v.LastSession = choice.Record
}

// startProxy is an HTTP proxy that knows only CONNECT.
func startProxy(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				header := make([]byte, 0, 1024)
				for !strings.HasSuffix(string(header), "\r\n\r\n") {
					var one [1]byte
					if _, err := conn.Read(one[:]); err != nil {
						return
					}
					header = append(header, one[0])
				}
				fields := strings.Fields(string(header))
				if len(fields) < 2 || fields[0] != "CONNECT" {
					return
				}
				upstream, err := net.Dial("tcp", fields[1])
				if err != nil {
					return
				}
				defer upstream.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
				go func() { _, _ = io.Copy(upstream, conn); _ = upstream.Close() }()
				_, _ = io.Copy(conn, upstream)
			}()
		}
	}()
	return listener.Addr().String()
}
