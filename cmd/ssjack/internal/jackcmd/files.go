package jackcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	jack "github.com/PHPCraftdream/mcp-jack"
	"github.com/PHPCraftdream/mcp-jack/userkey"
	ktav "github.com/ktav-lang/golang/pure"

	"github.com/PHPCraftdream/ssjack/cmd/ssjack/internal/keys"
	"github.com/PHPCraftdream/ssjack/internal/mcpdirectory"
)

const maxFile = 64 << 10

// Public and credential files may be JSON, as the mcp-jack SDK writes them, or
// Ktav, as this program and compose-jack write them when the name ends so.

// asJSON keeps a JSON object and converts a Ktav document; anything else is
// returned as it is and refused by its reader.
func asJSON(data []byte) []byte {
	if trimmed := bytes.TrimSpace(data); len(trimmed) == 0 || trimmed[0] == '{' {
		return trimmed
	}
	if value, err := ktav.Loads(string(data)); err == nil {
		if object, ok := value.(map[string]any); ok {
			if converted, err := json.Marshal(object); err == nil {
				return converted
			}
		}
	}
	return bytes.TrimSpace(data)
}

// asKtav renders a flat JSON object of the SDK.
func asKtav(data []byte) ([]byte, error) {
	var object map[string]any
	if err := json.Unmarshal(data, &object); err != nil {
		return nil, err
	}
	for name, value := range object {
		// The only number of these files is a small version.
		if number, ok := value.(float64); ok {
			object[name] = int64(number)
		}
	}
	text, err := ktav.Dumps(object)
	return []byte(text), err
}

func readFile(option, path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("--%s: not a readable regular file", option)
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("--%s: not a readable regular file", option)
	}
	defer file.Close()
	data, err := keys.ReadBounded(file, maxFile)
	if err != nil {
		return nil, fmt.Errorf("--%s: the file is too large or cannot be read", option)
	}
	return data, nil
}

// serverPublic reads the public file of "jack keygen server".
func serverPublic(path string) ([]byte, error) {
	data, err := readFile("server-public", path)
	if err != nil {
		return nil, err
	}
	invalid := errors.New("--server-public: not a public file of an mcp-jack server key")
	var public struct {
		Key string `json:"server_public_key"`
		KID string `json:"server_kid"`
	}
	decoder := json.NewDecoder(bytes.NewReader(asJSON(data)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&public) != nil || decoder.More() {
		return nil, invalid
	}
	key, err := jack.DecodeBase64URLFixed(public.Key, 32)
	if err != nil || jack.ValidatePublicKey(key) != nil || jack.KeyID(key) != public.KID {
		return nil, invalid
	}
	return key, nil
}

// userPublic reads a public user envelope and returns the key for the server.
func userPublic(path string) (string, error) {
	data, err := readFile("public", path)
	if err != nil {
		return "", err
	}
	identity, err := userkey.ImportClientPublicEnvelope(asJSON(data))
	if err != nil {
		return "", errors.New("--public: not a public file of an mcp-jack user key")
	}
	return jack.EncodeBase64URL(identity.PublicKey()), nil
}

func publicEnvelope(key interface{ PublicKey() []byte }) ([]byte, error) {
	return userkey.ExportPublicEnvelope(key)
}

var errKeyFile = errors.New("--key-file: not an mcp-jack user key (raw 32-byte seed, private envelope or client credential)")

// importedKey is a user key and what its file says about the server.
type importedKey struct {
	seed      []byte
	serverKey []byte
	audience  string
	url       string
}

// importKey reads the three SDK formats. The SDK validates a file completely;
// only then the seed is taken from it.
func importKey(path string) (importedKey, error) {
	data, err := readFile("key-file", path)
	if err != nil {
		return importedKey{}, err
	}
	defer clear(data)
	if len(data) == userkey.SeedSize {
		return importedKey{seed: bytes.Clone(data)}, nil
	}
	document := asJSON(data)
	defer clear(document)
	var credential struct {
		Type      string `json:"type"`
		Audience  string `json:"aud"`
		ClientKey string `json:"client_key"`
		ServerKID string `json:"server_kid"`
		ServerKey string `json:"server_public_key"`
		URL       string `json:"url"`
	}
	if json.Unmarshal(document, &credential) != nil {
		return importedKey{}, errKeyFile
	}
	if credential.Type != "user-key/credential/client" {
		seed, err := envelopeSeed(document)
		return importedKey{seed: seed}, err
	}
	serverKey, err := jack.DecodeBase64URLFixed(credential.ServerKey, 32)
	if err != nil {
		return importedKey{}, errKeyFile
	}
	if _, err := userkey.ImportCredential(document, userkey.ExpectedIdentity{
		URL: credential.URL, Aud: credential.Audience, ServerPublicKey: serverKey, ServerKID: credential.ServerKID,
	}); err != nil {
		return importedKey{}, errKeyFile
	}
	imported := importedKey{serverKey: serverKey, audience: credential.Audience, url: credential.URL}
	imported.seed, err = envelopeSeed([]byte(credential.ClientKey))
	return imported, err
}

func envelopeSeed(document []byte) ([]byte, error) {
	signer, err := userkey.ImportClientPrivateEnvelope(document)
	if err != nil {
		return nil, errKeyFile
	}
	var private struct {
		Seed string `json:"d"`
	}
	if json.Unmarshal(document, &private) != nil {
		return nil, errKeyFile
	}
	seed, err := jack.DecodeBase64URLFixed(private.Seed, userkey.SeedSize)
	if err != nil {
		return nil, errKeyFile
	}
	if key, err := userkey.ImportClientKey(seed); err != nil || key.KID() != signer.KID() {
		clear(seed)
		return nil, errKeyFile
	}
	return seed, nil
}

// gatewayPort accepts only the address form that an SSH route can use.
func gatewayPort(address string) (int, error) {
	parsed, err := url.Parse(address)
	if err == nil {
		if port, err := strconv.Atoi(parsed.Port()); err == nil && (mcpdirectory.JackBinding{Port: port}).Endpoint() == address {
			return port, nil
		}
	}
	return 0, errors.New("--key-file: through SSH the credential must be issued for http://127.0.0.1:PORT/mcp")
}

// newFile reserves an output file before anything is changed. finish writes it;
// without finish, close removes the empty file.
type newFile struct {
	file *os.File
	done bool
}

func createFile(option, path string) (*newFile, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("--%s: the file exists already or cannot be created", option)
	}
	return &newFile{file: file}, nil
}

func (f *newFile) finish(data []byte) error {
	f.done = true
	var err error
	if strings.EqualFold(filepath.Ext(f.file.Name()), ".ktav") {
		if data, err = asKtav(data); err != nil {
			return errors.Join(err, f.file.Close())
		}
	}
	n, err := f.file.Write(data)
	if err == nil && n == len(data) {
		err = f.file.Sync()
	}
	return errors.Join(err, f.file.Close())
}

func (f *newFile) close() {
	if !f.done {
		_ = f.file.Close()
		_ = os.Remove(f.file.Name())
	}
}
