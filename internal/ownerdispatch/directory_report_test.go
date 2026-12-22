package ownerdispatch

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/PHPCraftdream/ssjack/internal/ownerpacket"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

type editing struct {
	*recorder
	state *vault.Vault
}

func (e editing) EditAt(_ uint64, edit func(*vault.Vault) error) error { return edit(e.state) }

func TestKeeperReportsKeyOutcomesOfTheImportOnlyWhenAsked(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	pin, err := ssh.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	server := strings.Repeat("01", 16)
	for name, tc := range map[string]struct {
		path   string
		report bool
		code   string
	}{
		"plain source":              {path, true, "key-unencrypted-source"},
		"plain source, not asked":   {path, false, ""},
		"unreadable file":           {path + "-absent", true, "key-unreadable"},
		"unreadable file not asked": {path + "-absent", false, "operation"},
	} {
		t.Run(name, func(t *testing.T) {
			v := vault.NewDirectory()
			t.Cleanup(v.Close)
			v.Targets["production"] = vault.Target{Address: "example.invalid:22", User: "operator", Password: []byte("synthetic-password"), HostKeys: []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pin)))}, Usage: "both"}
			v.Servers[server] = vault.Server{Name: "production", Accounts: map[string]string{"main": "production"}}
			d, r, p, ctx := fixture(t)
			d.manager = editing{r, v}
			revision := uint64(42)
			reply := p.Dispatch(ctx, &ownerpacket.Command{Operation: "directory", Revision: &revision, Directory: &ownerpacket.DirectoryChange{
				Action: "add-account", ServerID: server, Report: tc.report,
				Fields: [][]byte{[]byte("second"), []byte("deploy"), []byte("key"), []byte(tc.path), []byte("both")},
			}})
			if reply.ErrorCode != tc.code {
				t.Fatalf("code = %q, want %q", reply.ErrorCode, tc.code)
			}
		})
	}
}
