package libdnsd

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// The gRPC methods of dnsd. A signature names the one it is meant for.
const (
	MethodSubmit      = "/dnsd.DynamicDNS/Submit"
	MethodTokenCreate = "/dnsd.ACMETokens/Create"
	MethodTokenRevoke = "/dnsd.ACMETokens/Revoke"
	MethodTokenList   = "/dnsd.ACMETokens/List"
)

// The ways a request can travel. A signature names the one it was made for.
const (
	TransportTLS       = "tls"
	TransportPlaintext = "plaintext"
)

// SignatureNamespace is the SSHSIG namespace of a request to dnsd. It keeps a
// signature made for another purpose with the same key from being a request,
// and a request from being anything else. The functions that sign a payload as
// it is, such as SignString, have no namespace: they refuse a payload that has
// the SSHSIG form instead.
const SignatureNamespace = "dnsd-request-v1@go-net-dns.github.io"

// nonceSize is the number of random bytes in a nonce.
const nonceSize = 16

// The reasons a Proof is refused before its signature is looked at.
var (
	ErrNoProof      = errors.New("the request carries no time and nonce")
	ErrBadNonce     = errors.New("the nonce is not the unpadded base64url form of 16 bytes")
	ErrBadTime      = errors.New("the time of the request is not after 1970")
	ErrBadTransport = errors.New("the transport of the request is neither " + TransportTLS + " nor " + TransportPlaintext)
)

// ErrNotUTF8 is returned for a request with text that is not valid UTF-8. JSON
// would change that text on the way, so its signature could not be checked.
var ErrNotUTF8 = errors.New("the request holds text that is not valid UTF-8")

// Proof is what makes a signed request good for one use, at one server, around
// one moment. All of it is covered by the signature.
type Proof struct {
	// Server is the host the client meant to reach: in lower case, without a
	// final dot, and without a port. With TLS, the server's certificate was
	// checked against it. An IP address has the form netip.Addr.String gives,
	// without a zone.
	Server string `json:"server"`
	// Transport is TransportTLS or TransportPlaintext.
	Transport string `json:"transport"`
	// Time is when the request was signed, in milliseconds since 1970 UTC.
	Time int64 `json:"time"`
	// Nonce is the unpadded base64url form of 16 random bytes.
	Nonce string `json:"nonce"`
}

// NewProof returns a Proof for server over transport, signed at now, with a
// fresh nonce.
func NewProof(server, transport string, now time.Time) *Proof {
	nonce := make([]byte, nonceSize)
	rand.Read(nonce) // never fails: crypto/rand ends the program instead
	return &Proof{
		Server:    server,
		Transport: transport,
		Time:      now.UnixMilli(),
		Nonce:     base64.RawURLEncoding.EncodeToString(nonce),
	}
}

// Check reports whether p is there and well formed: its nonce, its time and its
// transport. It does not compare the time, the server, the transport or the
// nonce with what the server expects.
func (p *Proof) Check() error {
	if p == nil {
		return ErrNoProof
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(p.Nonce)
	if err != nil || len(raw) != nonceSize || len(p.Nonce) != base64.RawURLEncoding.EncodedLen(nonceSize) {
		return ErrBadNonce
	}
	if p.Time <= 0 {
		return ErrBadTime
	}
	if p.Transport != TransportTLS && p.Transport != TransportPlaintext {
		return ErrBadTransport
	}
	return nil
}

// signedMessage returns the bytes to sign with publicKey, an authorized_keys
// line, for a call of method with fields, in the form OpenSSH's PROTOCOL.sshsig
// gives. Every part has its length in front, so two different requests never
// give the same bytes. The key is signed in its wire form, so the comment of the
// line is not covered.
func (p *Proof) signedMessage(method, publicKey string, fields ...string) (string, error) {
	if err := p.Check(); err != nil {
		return "", err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(publicKey))
	if err != nil {
		return "", fmt.Errorf("the public key of the request cannot be read: %w", err)
	}
	if !utf8.ValidString(p.Server) {
		return "", ErrNotUTF8
	}
	message := ssh.Marshal(struct {
		Method    string
		Server    string
		Transport string
		Time      uint64
		Nonce     string
		PublicKey []byte
	}{method, p.Server, p.Transport, uint64(p.Time), p.Nonce, key.Marshal()})
	for _, field := range fields {
		if !utf8.ValidString(field) {
			return "", ErrNotUTF8
		}
		message = append(message, ssh.Marshal(struct{ Field string }{field})...)
	}
	hash := sha512.Sum512(message)
	return string(ssh.Marshal(struct {
		Magic     [6]byte
		Namespace string
		Reserved  string
		Algorithm string
		Hash      []byte
	}{[6]byte([]byte(sshsigMagic)), SignatureNamespace, "", "sha512", hash[:]})), nil
}

// SignedMessage returns the bytes the signature of r covers.
func (r DynamicSubmitRequest) SignedMessage() (string, error) {
	return r.Proof.signedMessage(MethodSubmit, r.PublicKey, r.PayloadHCL)
}

// SignedMessage returns the bytes the signature of r covers.
func (r AcmeTokenCreateRequest) SignedMessage() (string, error) {
	return r.Proof.signedMessage(MethodTokenCreate, r.PublicKey, r.FQDN)
}

// SignedMessage returns the bytes the signature of r covers.
func (r AcmeTokenRevokeRequest) SignedMessage() (string, error) {
	return r.Proof.signedMessage(MethodTokenRevoke, r.PublicKey, r.FQDN, r.Token)
}

// SignedMessage returns the bytes the signature of r covers.
func (r AcmeTokenListRequest) SignedMessage() (string, error) {
	return r.Proof.signedMessage(MethodTokenList, r.PublicKey)
}
