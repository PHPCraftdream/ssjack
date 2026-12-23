// Package vaulttest holds fixtures shared by the vault packages' tests.
package vaulttest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/secretref"
	"github.com/PHPCraftdream/ssjack/internal/vault/internal/core"
	"github.com/PHPCraftdream/ssjack/internal/vault/internal/record"
)

func Target(t *testing.T) record.Target {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	block, err := ssh.MarshalPrivateKey(private, "test")
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	return record.Target{Address: "example.test:22", User: "test", PrivateKey: pem.EncodeToMemory(block), HostKeys: []string{string(ssh.MarshalAuthorizedKey(public))}}
}

func DirectoryFixture(t *testing.T) (*core.Vault, string) {
	t.Helper()
	v := core.New()
	target := Target(t)
	defer clear(target.PrivateKey)
	if err := v.InitializeDirectory("production", target); err != nil {
		v.Close()
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	id, err := v.ServerID("production")
	if err != nil {
		t.Fatal(err)
	}
	return v, id
}

func DirectoryRef(t *testing.T, version byte) string {
	t.Helper()
	r, err := secretref.New([16]byte{1}, [16]byte{2}, [16]byte{version}, [16]byte{4})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := secretref.Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func OwnerID(value byte) string {
	id := [16]byte{value}
	return hex.EncodeToString(id[:])
}

func RotationIdentity(t *testing.T) ([]byte, []byte) {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "rotation-test")
	if err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(public), pem.EncodeToMemory(block)
}

func Public(t *testing.T, private []byte) []byte {
	t.Helper()
	key, err := ssh.ParsePrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(key.PublicKey())
}

func ProxyFixture(t *testing.T) (*core.Vault, string, string) {
	t.Helper()
	v, server := DirectoryFixture(t)
	first := v.Servers[server].Accounts["main"]
	target := record.OwnTarget(v.Targets[first])
	target.PrivateKey, target.Password, target.User = nil, []byte("synthetic SSH password"), "second"
	defer clear(target.Password)
	if err := v.SetAccount(server, "second", target); err != nil {
		t.Fatal(err)
	}
	return v, server, first
}

func RemoteFixture(t *testing.T) (*core.Vault, string, string) {
	t.Helper()
	v, ssh := DirectoryFixture(t)
	v.RemoteMCP = mcpdirectory.New()
	server, err := v.RemoteMCP.AddServer("docs", "https://docs.invalid/mcp")
	if err != nil {
		t.Fatal(err)
	}
	account, err := v.RemoteMCP.AddAccount(mcpdirectory.Account{ServerID: server, Name: "work", Enabled: true, Auth: mcpdirectory.Authentication{Kind: "bearer", Secret: []byte("synthetic-private-MCP-token")}})
	if err != nil {
		t.Fatal(err)
	}
	return v, ssh, account
}

func Context(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}
