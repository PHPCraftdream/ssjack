package wire

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"time"
	"unicode/utf8"

	"github.com/ktav-lang/golang/pure"
)

const MaxFrame = 256 * 1024

type Auth struct {
	Version int    `json:"version"`
	Session string `json:"session"`
	Token   string `json:"token"`
}

type Reply struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	Data  string `json:"data,omitempty"`
}

type Request struct {
	Operation string `json:"operation"`
	Data      string `json:"data,omitempty"`
}

func RandomToken() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

// Ktav cannot carry every text inside a text: data with a trailing space in a
// line, for example, has no canonical form. Such a message travels as bytes.
type bytesRequest struct {
	Operation string `json:"operation"`
	DataBytes []byte `json:"data_bytes"`
}

type bytesReply struct {
	OK         bool   `json:"ok"`
	ErrorBytes []byte `json:"error_bytes"`
	DataBytes  []byte `json:"data_bytes"`
}

func emit(value any) (string, error) {
	text, err := pure.EmitCanonical(value)
	if err == nil {
		return text, nil
	}
	switch v := value.(type) {
	case Request:
		return pure.EmitCanonical(bytesRequest{v.Operation, []byte(v.Data)})
	case Reply:
		return pure.EmitCanonical(bytesReply{v.OK, []byte(v.Error), []byte(v.Data)})
	}
	return "", err
}

// load accepts both forms of a message.
func load(text string, value any) error {
	if err := pure.LoadsInto(text, value); err != nil {
		return err
	}
	invalid := errors.New("invalid Ktav message")
	switch v := value.(type) {
	case *Request:
		if v.Data != "" {
			return nil
		}
		var b bytesRequest
		if pure.LoadsInto(text, &b) != nil || !utf8.Valid(b.DataBytes) {
			return invalid
		}
		v.Data = string(b.DataBytes)
	case *Reply:
		if v.Data != "" || v.Error != "" {
			return nil
		}
		var b bytesReply
		if pure.LoadsInto(text, &b) != nil || !utf8.Valid(b.ErrorBytes) || !utf8.Valid(b.DataBytes) {
			return invalid
		}
		v.Error, v.Data = string(b.ErrorBytes), string(b.DataBytes)
	}
	return nil
}

func Write(w io.Writer, value any) error {
	text, err := emit(value)
	if err != nil {
		return err
	}
	data := []byte(text)
	if len(data) == 0 || len(data) > MaxFrame {
		return errors.New("Ktav frame has an invalid size")
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(data)))
	if err := writeAll(w, size[:]); err != nil {
		return err
	}
	return writeAll(w, data)
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func Read(r io.Reader, value any) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > MaxFrame {
		return errors.New("invalid Ktav frame size")
	}
	data := make([]byte, int(n))
	if _, err := io.ReadFull(r, data); err != nil {
		return err
	}
	if !utf8.Valid(data) || load(string(data), value) != nil {
		return errors.New("invalid Ktav message")
	}
	return nil
}

func Encode(value any) (string, error) {
	if value == nil {
		value = struct{}{}
	}
	text, err := pure.EmitCanonical(value)
	if err != nil {
		return "", errors.New("failed to encode Ktav data")
	}
	return text, nil
}

func DecodeStrict(data string, value any, allowed ...string) error {
	if !utf8.ValidString(data) {
		return errors.New("invalid Ktav arguments")
	}
	parsed, err := pure.Loads(data)
	if err != nil {
		return errors.New("invalid Ktav arguments")
	}
	fields, ok := parsed.(map[string]any)
	if !ok || len(fields) != len(allowed) {
		return errors.New("invalid Ktav arguments")
	}
	for _, key := range allowed {
		if _, ok := fields[key]; !ok {
			return errors.New("invalid Ktav arguments")
		}
	}
	if pure.LoadsInto(data, value) != nil {
		return errors.New("invalid Ktav arguments")
	}
	return nil
}

func Decode(data string, value any) error {
	if !utf8.ValidString(data) || pure.LoadsInto(data, value) != nil {
		return errors.New("invalid Ktav arguments")
	}
	return nil
}

func ServerTLS() (*tls.Config, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, "", err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "keykeeper-session"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, "", err
	}
	fingerprint := sha256.Sum256(der)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}, hex.EncodeToString(fingerprint[:]), nil
}

func ClientTLS(pin string) (*tls.Config, error) {
	expected, err := hex.DecodeString(pin)
	if err != nil || len(expected) != sha256.Size {
		return nil, errors.New("invalid keeper certificate fingerprint")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		// Trust is pinned to this session's certificate rather than a system CA.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 {
				return errors.New("keeper certificate verification failed")
			}
			cert := state.PeerCertificates[0]
			actual := sha256.Sum256(cert.Raw)
			if subtle.ConstantTimeCompare(expected, actual[:]) != 1 || time.Now().Before(cert.NotBefore) || time.Now().After(cert.NotAfter) {
				return errors.New("keeper certificate verification failed")
			}
			return nil
		},
	}, nil
}
