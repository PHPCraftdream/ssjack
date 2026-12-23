// Package jackcmd implements "ssjack jack": keys of remote mcp-jack servers in
// the encrypted database, and users and invites on those servers.
package jackcmd

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
	"github.com/PHPCraftdream/ssjack/internal/vault"
)

var ErrArguments = errors.New("invalid jack command; use ssjack help jack")

type spec struct {
	name     string
	required []string
	optional []string
}

// connection options describe the server when a key is stored.
var connection = []string{"url", "ssh-server", "ssh-account", "port", "audience", "server-public", "encryption", "replace", "create"}

var specs = []spec{
	{"enroll", []string{"invite-file", "admin"}, connection},
	{"import", []string{"key-file"}, append([]string{"no-check"}, connection...)},
	{"keygen", []string{"public-file"}, connection},
	{"public", []string{"public-file"}, nil},
	{"whoami", nil, nil},
	{"key-rotate", nil, nil},
	{"encryption", []string{"mode"}, []string{"no-check"}},
	{"tools", nil, nil},
	{"call", []string{"tool"}, []string{"args", "args-file"}},
	{"user-list", nil, nil},
	{"user-get", []string{"kid"}, nil},
	{"user-create", []string{"public", "name", "admin"}, []string{"not-before", "not-after"}},
	{"user-set-admin", []string{"kid", "admin"}, nil},
	{"user-revoke", []string{"kid"}, nil},
	{"invite-create", []string{"invite-file", "admin"}, []string{"ttl-seconds", "key-ttl-seconds"}},
	{"invite-list", nil, nil},
	{"invite-list-used", nil, nil},
	{"invite-revoke", []string{"invite-id"}, nil},
}

// Names lists the commands for the help topic.
func Names() []string {
	names := make([]string, len(specs))
	for i, s := range specs {
		names[i] = s.name
	}
	return names
}

type request struct {
	command, server, account string
	values                   map[string]string
}

func (r request) has(name string) bool  { _, ok := r.values[name]; return ok }
func (r request) flag(name string) bool { return r.values[name] == "true" }
func (r request) number(name string) int64 {
	n, _ := strconv.ParseInt(r.values[name], 10, 64)
	return n
}

func (r request) optional(name string) *int64 {
	if !r.has(name) {
		return nil
	}
	n := r.number(name)
	return &n
}

// parse accepts --name value and --name=value; replace, create and no-check
// take no value.
func parse(args []string, server, account string) (request, error) {
	r := request{server: server, account: account, values: map[string]string{}}
	if len(args) == 0 {
		return r, ErrArguments
	}
	index := slices.IndexFunc(specs, func(s spec) bool { return s.name == args[0] })
	if index < 0 {
		return r, ErrArguments
	}
	s := specs[index]
	r.command = s.name
	for i := 1; i < len(args); i++ {
		name, value, assigned := strings.Cut(strings.TrimPrefix(args[i], "--"), "=")
		if !strings.HasPrefix(args[i], "--") || r.has(name) {
			return r, ErrArguments
		}
		selector := name == "server" || name == "account"
		if !selector && !slices.Contains(s.required, name) && !slices.Contains(s.optional, name) {
			return r, ErrArguments
		}
		if name == "replace" || name == "create" || name == "no-check" {
			if assigned {
				return r, ErrArguments
			}
			value = "true"
		} else if !assigned {
			if i++; i == len(args) {
				return r, ErrArguments
			}
			value = args[i]
		}
		if !acceptable(name, value) {
			return r, ErrArguments
		}
		r.values[name] = value
	}
	for name, target := range map[string]*string{"server": &r.server, "account": &r.account} {
		if value, ok := r.values[name]; ok {
			if *target != "" && *target != value {
				return r, ErrArguments
			}
			*target = value
		}
		if vault.ValidateName(*target) != nil {
			return r, ErrArguments
		}
	}
	for _, name := range s.required {
		if !r.has(name) {
			return r, ErrArguments
		}
	}
	if r.has("create") && r.has("replace") || r.has("args") && r.has("args-file") {
		return r, ErrArguments
	}
	return r, nil
}

func acceptable(name, value string) bool {
	if value == "" || len(value) > 4096 || !utf8.ValidString(value) || strings.HasPrefix(value, "--") ||
		strings.ContainsFunc(value, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return false
	}
	low, high := int64(0), int64(1)<<53-1
	switch name {
	case "admin":
		return value == "true" || value == "false"
	case "encryption", "mode":
		_, err := mcpdirectory.ParseEncryption(value)
		return err == nil
	case "port":
		low, high = 1, 65535
	case "ttl-seconds", "key-ttl-seconds":
		low = 1
	case "not-before", "not-after":
	default:
		return true
	}
	n, err := strconv.ParseInt(value, 10, 64)
	return err == nil && n >= low && n <= high && strconv.FormatInt(n, 10) == value
}
