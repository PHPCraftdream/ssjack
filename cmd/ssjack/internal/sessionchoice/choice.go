// Package sessionchoice offers the owner everything of an open database that a
// session may use: SSH accounts, remote MCP connections and secrets.
package sessionchoice

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/ownerdb"
	"github.com/PHPCraftdream/ssjack/internal/sessionmemory"
	"github.com/PHPCraftdream/ssjack/internal/sessionselect"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

const (
	sectionSSH    = "SSH"
	sectionJack   = "MCP-JACK"
	sectionMCP    = "MCP"
	sectionSecret = "SECRETS"
)

// SSH is an account under the name that the session shows.
type SSH struct{ Name, Profile string }

// Choice is what the session may use, and nothing else.
type Choice struct {
	SSH     []SSH // the first one runs applications
	MCP     []mcpdirectory.Binding
	Secrets map[string]bool // by id
	Record  *sessionmemory.Record
}

// Context names the choice of MCP connections in the MCP directory.
func (c Choice) Context() string {
	if len(c.SSH) == 0 {
		return mcpdirectory.NoSSH
	}
	return c.SSH[0].Profile
}

// Options restrict the offer by the command line.
type Options struct {
	NoSSH   bool
	Profile string // the SSH account that the owner named
}

type item struct {
	entry   sessionselect.Entry
	token   string
	hidden  bool // stays as it was
	ssh     SSH
	binding mcpdirectory.Binding
	secret  string
}

// Offer is the list for one start.
type Offer struct {
	items   []item
	options Options
	last    *sessionmemory.Record
	names   map[string]string // SSH servers by id
}

// New lists the database. Entries of the last session are chosen in advance;
// without one only the SSH account is, which was always used.
func New(v *vault.Vault, options Options) *Offer {
	o := &Offer{options: options, last: v.LastSession, names: map[string]string{}}
	o.ssh(v)
	if v.RemoteMCP != nil {
		o.mcp(v.RemoteMCP.Metadata())
	}
	o.secrets(v)
	return o
}

func (o *Offer) add(i item, preset bool) {
	chosen, known := o.last.Find(i.token)
	i.entry.Checked = chosen || o.last == nil && preset
	i.entry.New = o.last != nil && !known
	o.items = append(o.items, i)
}

func (o *Offer) ssh(v *vault.Vault) {
	var found []item
	for id, server := range v.Servers {
		o.names[id] = server.Name
		for account, profile := range server.Accounts {
			target := v.Targets[profile]
			if target.RequireUsage("agent") != nil {
				continue
			}
			name := server.Name + "/" + account
			found = append(found, item{
				entry: sessionselect.Entry{Section: sectionSSH, Name: name, Detail: target.User + "@" + target.Address},
				token: sessionmemory.Token("ssh", append([]string{profile, target.Address, target.User}, target.HostKeys...)...),
				ssh:   SSH{Name: name, Profile: profile}, hidden: o.options.NoSSH,
			})
		}
	}
	slices.SortFunc(found, func(a, b item) int { return strings.Compare(a.ssh.Name, b.ssh.Name) })
	_, hasMain := v.Targets["main"]
	for _, i := range found {
		o.add(i, i.ssh.Profile == "main" || !hasMain && len(found) == 1)
		if o.options.Profile != "" {
			o.items[len(o.items)-1].entry.Checked = i.ssh.Profile == o.options.Profile
		}
	}
}

func (o *Offer) mcp(metadata mcpdirectory.Metadata) {
	servers := map[string]mcpdirectory.ServerMetadata{}
	for _, server := range metadata.Servers {
		servers[server.ID] = server
	}
	signed := map[string]string{}
	for _, b := range metadata.JackBindings {
		detail := b.URL
		if detail == "" {
			detail = fmt.Sprintf("through SSH %s/%s, port %d", o.names[b.SSHServerID], b.SSHAccount, b.Port)
		}
		signed[b.AccountID] = detail + ", encryption " + mcpdirectory.EncryptionMode(b.Encryption)
	}
	// A database of an earlier version remembers MCP choices per SSH account.
	var earlier []mcpdirectory.Binding
	context := Choice{SSH: o.chosenSSH()}.Context()
	if o.last == nil {
		earlier = metadata.Last[context]
	}
	for _, section := range []string{sectionJack, sectionMCP} {
		for _, account := range metadata.Accounts {
			detail, jack := signed[account.ID]
			if jack != (section == sectionJack) {
				continue
			}
			server := servers[account.ServerID]
			i := item{
				entry:   sessionselect.Entry{Section: section, Name: server.Name + "/" + account.Name, Detail: detail},
				binding: mcpdirectory.Binding{ServerID: server.ID, AccountID: account.ID, ServerRevision: server.Revision, AccountRevision: account.Revision},
			}
			if !jack {
				i.entry.Detail = server.URL
			}
			if !server.Enabled || !account.Enabled {
				i.entry.Blocked = "disabled"
			}
			i.token = sessionmemory.Token("mcp", i.binding.ServerID, i.binding.AccountID, fmt.Sprint(i.binding.ServerRevision), fmt.Sprint(i.binding.AccountRevision))
			o.add(i, slices.Contains(earlier, i.binding))
		}
	}
}

func (o *Offer) secrets(v *vault.Vault) {
	for _, id := range slices.Sorted(maps.Keys(v.Secrets)) {
		secret := v.Secrets[id]
		i := item{
			entry:  sessionselect.Entry{Section: sectionSecret, Name: secret.Name, Detail: "global"},
			token:  sessionmemory.Token("secret", id, secret.ServerID),
			secret: id,
		}
		if secret.ServerID != "" {
			i.entry.Detail = "only for SSH " + o.names[secret.ServerID]
		}
		if secret.Ref != "" {
			i.entry.Blocked = "no value, set it again"
		}
		o.add(i, false)
	}
}

// Decide reports whether there is anything to ask. An SSH account that is named
// or the only one leaves nothing to decide.
func (o *Offer) Decide() bool {
	ssh := 0
	for _, i := range o.items {
		if i.ssh.Profile == "" {
			return true
		}
		if !i.hidden && o.options.Profile == "" {
			ssh++
		}
	}
	return ssh > 1
}

// HasMCP reports remote connections, which need the owner's confirmation.
func (o *Offer) HasMCP() bool {
	return slices.ContainsFunc(o.items, func(i item) bool { return i.binding.AccountID != "" })
}

// Model is the list for the terminal.
func (o *Offer) Model() (*sessionselect.Model, error) {
	var entries []sessionselect.Entry
	for _, i := range o.items {
		if !i.hidden {
			entries = append(entries, i.entry)
		}
	}
	return sessionselect.New(entries, sessionselect.Limit{Max: mcpdirectory.MaxSelections, Sections: []string{sectionJack, sectionMCP}}, sectionSSH, sectionJack, sectionMCP)
}

// Apply takes the result of the list. ok is false for more MCP connections than
// a session can have.
func (o *Offer) Apply(chosen []bool) (choice Choice, ok bool) {
	next := 0
	for index := range o.items {
		if !o.items[index].hidden && next < len(chosen) {
			o.items[index].entry.Checked = chosen[next]
			next++
		}
	}
	choice = o.Choice()
	return choice, next == len(chosen) && len(choice.MCP) <= mcpdirectory.MaxSelections
}

// Choice is the current state of the list.
func (o *Offer) Choice() Choice {
	c := Choice{SSH: o.chosenSSH(), MCP: []mcpdirectory.Binding{}, Secrets: map[string]bool{}, Record: &sessionmemory.Record{}}
	for _, i := range o.items {
		if i.hidden {
			// Keep what the last session knew about it.
			if was, known := o.last.Find(i.token); known {
				c.Record.Add(i.token, was)
			}
			continue
		}
		c.Record.Add(i.token, i.entry.Checked)
		if !i.entry.Checked || i.entry.Blocked != "" {
			continue
		}
		if i.binding.AccountID != "" {
			c.MCP = append(c.MCP, i.binding)
		} else if i.secret != "" {
			c.Secrets[i.secret] = true
		}
	}
	return c
}

func (o *Offer) chosenSSH() []SSH {
	var result []SSH
	for _, i := range o.items {
		if i.ssh.Profile == "" || i.hidden || !i.entry.Checked {
			continue
		}
		if i.ssh.Profile == o.options.Profile || i.ssh.Profile == "main" && o.options.Profile == "" {
			result = slices.Insert(result, 0, i.ssh)
		} else {
			result = append(result, i.ssh)
		}
	}
	return result
}

// Summary is one line without anything private.
func (o *Offer) Summary(c Choice) string {
	var parts []string
	for _, account := range c.SSH {
		parts = append(parts, "SSH "+account.Name)
	}
	for _, i := range o.items {
		if i.binding.AccountID != "" && slices.Contains(c.MCP, i.binding) {
			parts = append(parts, i.entry.Section+" "+i.entry.Name)
		}
	}
	parts = append(parts, fmt.Sprintf("%d of %d secrets", len(c.Secrets), o.count(sectionSecret)))
	return "This session may use: " + strings.Join(parts, ", ")
}

func (o *Offer) count(section string) int {
	count := 0
	for _, i := range o.items {
		if i.entry.Section == section {
			count++
		}
	}
	return count
}

// Keeper is the open owner database.
type Keeper interface {
	RememberSessionAt(context.Context, uint64, [32]byte, string, []mcpdirectory.Binding, *sessionmemory.Record) error
}

// Remember queues the choice for saving. A pending key rotation blocks every
// edit; unless the saved choice is needed, it does not stop the session.
func Remember(ctx context.Context, owner Keeper, digest [32]byte, choice Choice, needed bool) (bool, error) {
	err := owner.RememberSessionAt(ctx, 0, digest, choice.Context(), choice.MCP, choice.Record)
	if errors.Is(err, ownerdb.ErrPending) && !needed {
		fmt.Fprintln(os.Stderr, "The choice is used but not remembered: the database has a pending change; see ssjack owner pending.")
		return false, nil
	}
	return err == nil, err
}
