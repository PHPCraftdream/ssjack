package mcpdirectory

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var namePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)
var headerPattern = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$")

// NoSSH is the Last context of a session without an SSH account. No profile
// can have this name.
const NoSSH = "@mcp"

func validContext(name string) bool { return name == NoSSH || namePattern.MatchString(name) }

func validID(id string) bool {
	raw, err := hex.DecodeString(id)
	return err == nil && len(raw) == 16 && hex.EncodeToString(raw) == id && !bytes.Equal(raw, make([]byte, 16))
}
func validURL(value string) bool {
	if len(value) == 0 || len(value) > 2048 || strings.ContainsAny(value, "\x00\r\n\t ") {
		return false
	}
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(u.Path, "\x00\r\n") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strings.Trim(port, "0123456789") != "" {
			return false
		}
	}
	if strings.Contains(u.Hostname(), ":") && net.ParseIP(u.Hostname()) == nil {
		return false
	}
	return u.String() == value
}
func validHeaderName(name string) bool {
	if !headerPattern.MatchString(name) || http.CanonicalHeaderKey(name) != name {
		return false
	}
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, "mcp-") || strings.HasPrefix(lower, "x-forwarded-") {
		return false
	}
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "host", "connection", "content-length", "content-type", "accept", "accept-encoding", "transfer-encoding", "trailer", "te", "upgrade", "origin", "forwarded", "user-agent":
		return false
	}
	return true
}
func validSecret(value []byte) bool {
	return len(value) > 0 && len(value) <= 8192 && utf8.Valid(value) && !bytes.ContainsAny(value, "\x00\r\n")
}
func validAccount(a Account) bool {
	if !validID(a.ServerID) || !namePattern.MatchString(a.Name) || a.Revision == 0 || len(a.Headers) > 4 {
		return false
	}
	switch a.Auth.Kind {
	case "none":
		if a.Auth.Username != "" || len(a.Auth.Secret) != 0 {
			return false
		}
	case "bearer":
		if a.Auth.Username != "" || !validSecret(a.Auth.Secret) {
			return false
		}
		for _, c := range a.Auth.Secret {
			if c < 33 || c > 126 {
				return false
			}
		}
	case "basic":
		if a.Auth.Username == "" || len(a.Auth.Username) > 256 || !utf8.ValidString(a.Auth.Username) || strings.ContainsAny(a.Auth.Username, ":\x00\r\n") || !validSecret(a.Auth.Secret) {
			return false
		}
	default:
		return false
	}
	seen := make(map[string]bool)
	for _, h := range a.Headers {
		if !validHeaderName(h.Name) || !validSecret(h.Value) || seen[h.Name] {
			return false
		}
		seen[h.Name] = true
	}
	return true
}

// ValidateAccount applies the stored-record contract without exposing values.
func ValidateAccount(account Account) error {
	if !validAccount(account) {
		return ErrInvalid
	}
	return nil
}

func (d *Directory) Validate() error {
	if d == nil {
		return nil
	}
	if d.Servers == nil || d.Accounts == nil || d.Last == nil || len(d.Servers) > MaxServers || len(d.Accounts) > MaxAccounts || len(d.Last) > 64 || (d.JackBindings != nil && len(d.JackBindings) > MaxAccounts) {
		return ErrInvalid
	}
	names := make(map[string]bool)
	for id, s := range d.Servers {
		if !validID(id) || !namePattern.MatchString(s.Name) || !validURL(s.URL) || s.Revision == 0 || names[s.Name] {
			return ErrInvalid
		}
		names[s.Name] = true
	}
	names = make(map[string]bool)
	for id, a := range d.Accounts {
		if !validID(id) || !validAccount(a) {
			return ErrInvalid
		}
		if _, ok := d.Servers[a.ServerID]; !ok {
			return ErrInvalid
		}
		key := a.ServerID + "/" + a.Name
		if names[key] {
			return ErrInvalid
		}
		names[key] = true
	}
	for context, selected := range d.Last {
		if !validContext(context) || len(selected) > MaxSelections {
			return ErrInvalid
		}
		seen := make(map[string]bool)
		for _, b := range selected {
			a, ok := d.Accounts[b.AccountID]
			if !ok || !validID(b.ServerID) || a.ServerID != b.ServerID || b.ServerRevision == 0 || b.AccountRevision == 0 || seen[b.AccountID] {
				return ErrInvalid
			}
			seen[b.AccountID] = true
		}
	}
	for id, binding := range d.JackBindings {
		if !validID(id) || !binding.validFor(id, d.Accounts) {
			return ErrInvalid
		}
	}
	return nil
}

func (d *Directory) Record() map[string]any {
	servers, accounts, last := make(map[string]any), make(map[string]any), make(map[string]any)
	for id, s := range d.Servers {
		servers[id] = map[string]any{"name": s.Name, "url": s.URL, "enabled": s.Enabled, "revision": s.Revision}
	}
	for id, a := range d.Accounts {
		headers := make([]any, 0, len(a.Headers))
		for _, h := range a.Headers {
			headers = append(headers, map[string]any{"name": h.Name, "value": h.Value})
		}
		accounts[id] = map[string]any{"server_id": a.ServerID, "name": a.Name, "enabled": a.Enabled, "revision": a.Revision, "auth": map[string]any{"kind": a.Auth.Kind, "username": a.Auth.Username, "secret": a.Auth.Secret}, "headers": headers}
	}
	for context, selected := range d.Last {
		bindings := make([]any, 0, len(selected))
		for _, b := range selected {
			bindings = append(bindings, map[string]any{"server_id": b.ServerID, "account_id": b.AccountID, "server_revision": b.ServerRevision, "account_revision": b.AccountRevision})
		}
		last[context] = bindings
	}
	result := map[string]any{"servers": servers, "accounts": accounts, "last": last}
	if len(d.JackBindings) != 0 {
		bindings := make(map[string]any, len(d.JackBindings))
		for id, b := range d.JackBindings {
			bindings[id] = map[string]any{"server_id": b.ServerID, "account_name": b.AccountName, "seed": append([]byte(nil), b.Seed...), "user_kid": b.UserKID, "server_key": append([]byte(nil), b.ServerKey...), "server_kid": b.ServerKID, "audience": b.Audience, "port": b.Port, "ssh_server_id": b.SSHServerID, "ssh_account": b.SSHAccount, "era": b.Era, "revision": b.Revision, "generation": append([]byte(nil), b.Generation...)}
			if b.Direct() {
				bindings[id].(map[string]any)["url"] = b.URL
			}
			if b.Encryption != "" {
				bindings[id].(map[string]any)["encryption"] = b.Encryption
			}
		}
		result["jack_bindings"] = bindings
	}
	return result
}

func object(raw any, keys ...string) (map[string]any, bool) {
	value, ok := raw.(map[string]any)
	if !ok || len(value) != len(keys) {
		return nil, false
	}
	for _, key := range keys {
		if _, ok := value[key]; !ok {
			return nil, false
		}
	}
	return value, true
}

func integerValue(value any) bool {
	_, ok := integerUint(value)
	return ok
}

func integerUint(value any) (uint64, bool) {
	switch n := value.(type) {
	case uint:
		return uint64(n), true
	case uint8:
		return uint64(n), true
	case uint16:
		return uint64(n), true
	case uint32:
		return uint64(n), true
	case uint64:
		return n, true
	case int:
		if n >= 0 {
			return uint64(n), true
		}
	case int8:
		if n >= 0 {
			return uint64(n), true
		}
	case int16:
		if n >= 0 {
			return uint64(n), true
		}
	case int32:
		if n >= 0 {
			return uint64(n), true
		}
	case int64:
		if n >= 0 {
			return uint64(n), true
		}
	case *big.Int:
		if n != nil && n.Sign() >= 0 && n.IsUint64() {
			return n.Uint64(), true
		}
	case big.Int:
		if n.Sign() >= 0 && n.IsUint64() {
			return n.Uint64(), true
		}
	}
	return 0, false
}

func integerInt(value any) (int, bool) {
	n, ok := integerUint(value)
	if !ok || n > 65535 {
		return 0, false
	}
	return int(n), true
}

// ValidateFields rejects unknown nested data before typed decoding can discard it.
func ValidateFields(raw any) error {
	d, ok := object(raw, "servers", "accounts", "last")
	if !ok {
		d, ok = object(raw, "servers", "accounts", "last", "jack_bindings")
	}
	if !ok {
		return ErrInvalid
	}
	servers, ok := d["servers"].(map[string]any)
	if !ok || len(servers) > MaxServers {
		return ErrInvalid
	}
	accounts, ok := d["accounts"].(map[string]any)
	if !ok || len(accounts) > MaxAccounts {
		return ErrInvalid
	}
	last, ok := d["last"].(map[string]any)
	if !ok || len(last) > 64 {
		return ErrInvalid
	}
	for _, raw := range servers {
		if _, ok := object(raw, "name", "url", "enabled", "revision"); !ok {
			return ErrInvalid
		}
	}
	for _, raw := range accounts {
		a, ok := object(raw, "server_id", "name", "enabled", "revision", "auth", "headers")
		if !ok {
			return ErrInvalid
		}
		if _, ok := object(a["auth"], "kind", "username", "secret"); !ok {
			return ErrInvalid
		}
		headers, ok := a["headers"].([]any)
		if !ok || len(headers) > 4 {
			return ErrInvalid
		}
		for _, h := range headers {
			if _, ok := object(h, "name", "value"); !ok {
				return ErrInvalid
			}
		}
	}
	for _, selected := range last {
		items, ok := selected.([]any)
		if !ok || len(items) > MaxSelections {
			return ErrInvalid
		}
		for _, item := range items {
			if _, ok := object(item, "server_id", "account_id", "server_revision", "account_revision"); !ok {
				return ErrInvalid
			}
		}
	}
	if rawBindings, exists := d["jack_bindings"]; exists {
		bindings, ok := rawBindings.(map[string]any)
		if !ok || len(bindings) > MaxAccounts {
			return ErrInvalid
		}
		for id, raw := range bindings {
			keys := []string{"server_id", "account_name", "seed", "user_kid", "server_key", "server_kid", "audience", "port", "ssh_server_id", "ssh_account", "era", "revision", "generation"}
			fields, _ := raw.(map[string]any)
			for _, key := range []string{"url", "encryption"} {
				if value, exists := fields[key]; exists {
					if text, _ := value.(string); text == "" {
						return ErrInvalid
					}
					keys = append(keys, key)
				}
			}
			binding, ok := object(raw, keys...)
			address, _ := binding["url"].(string)
			mode, _ := binding["encryption"].(string)
			if !ok || !validID(id) || !validEncryption(mode) {
				return ErrInvalid
			}
			for _, key := range []string{"server_id", "account_name", "user_kid", "server_kid", "audience", "ssh_server_id", "ssh_account", "era"} {
				value, ok := binding[key].(string)
				if !ok {
					return ErrInvalid
				}
				if key == "account_name" && !namePattern.MatchString(value) {
					return ErrInvalid
				}
				if key == "server_id" && !validID(value) {
					return ErrInvalid
				}
				if key == "user_kid" || key == "server_kid" {
					if len(value) != 43 || strings.Trim(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
						return ErrInvalid
					}
				}
				if key == "audience" && !validText(value, 1, 256) {
					return ErrInvalid
				}
				if key == "era" && value != "legacy" {
					return ErrInvalid
				}
			}
			for _, key := range []string{"seed", "server_key"} {
				rawBytes, ok := binding[key].(string)
				if !ok || len(rawBytes) != 44 {
					return ErrInvalid
				}
				decoded, err := base64.StdEncoding.DecodeString(rawBytes)
				valid := err == nil && len(decoded) == 32 && base64.StdEncoding.EncodeToString(decoded) == rawBytes
				clear(decoded)
				if !valid {
					return ErrInvalid
				}
			}
			port, ok := integerInt(binding["port"])
			if !ok || !validRoute(address, mode, port, binding["ssh_server_id"].(string), binding["ssh_account"].(string)) {
				return ErrInvalid
			}
			revision, ok := integerUint(binding["revision"])
			if !ok || revision == 0 {
				return ErrInvalid
			}
			generationText, generationOK := binding["generation"].(string)
			if !generationOK || len(generationText) != 24 {
				return ErrInvalid
			}
			generation, generationErr := base64.StdEncoding.DecodeString(generationText)
			validGeneration := generationErr == nil && len(generation) == 16 && base64.StdEncoding.EncodeToString(generation) == generationText
			clear(generation)
			if !validGeneration {
				return ErrInvalid
			}
		}
	}
	return nil
}
