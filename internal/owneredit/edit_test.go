package owneredit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func keyFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPrivateKeyImportDistinguishesEveryRefusal(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plainBlock, err := ssh.MarshalPrivateKey(private, "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	phrase := []byte("synthetic-key-phrase")
	sealedBlock, err := ssh.MarshalPrivateKeyWithPassphrase(private, "synthetic", phrase)
	if err != nil {
		t.Fatal(err)
	}
	plain := keyFile(t, "plain", pem.EncodeToMemory(plainBlock))
	sealed := keyFile(t, "sealed", pem.EncodeToMemory(sealedBlock))
	for name, tc := range map[string]struct {
		path   string
		phrase []byte
		want   error
	}{
		"plain":       {plain, nil, nil},
		"sealed":      {sealed, phrase, nil},
		"no phrase":   {sealed, nil, ErrKeyPassphraseRequired},
		"wrong":       {sealed, []byte("synthetic-wrong"), ErrKeyPassphrase},
		"format":      {keyFile(t, "other", []byte("synthetic-not-a-key")), nil, ErrKeyFormat},
		"missing":     {filepath.Join(t.TempDir(), "absent"), nil, ErrKeyUnreadable},
		"directory":   {t.TempDir(), nil, ErrKeyUnreadable},
		"oversized":   {keyFile(t, "large", bytes.Repeat([]byte{'a'}, maxKeyFile+1)), nil, ErrKeyUnreadable},
		"empty input": {keyFile(t, "empty", nil), nil, ErrKeyFormat},
	} {
		t.Run(name, func(t *testing.T) {
			imported, err := loadPrivateKey(tc.path, tc.phrase)
			defer clear(imported)
			if err != tc.want || (err != nil && !errors.Is(err, ErrChange)) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			if tc.want == nil {
				if _, err := ssh.ParsePrivateKey(imported); err != nil {
					t.Fatal("imported key is not an unencrypted payload")
				}
			}
		})
	}
	if !Unencrypted(plain) || Unencrypted(sealed) {
		t.Fatal("source encryption was misreported")
	}
	data, err := readPrivateKey(plain)
	if err != nil || cap(data) != len(data) {
		t.Fatal("key was not read into an exactly sized buffer")
	}
}
