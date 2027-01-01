package libdnsd

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"time"

	"golang.org/x/crypto/ssh"
)

// The gRPC methods of dnsd. A signature names the one it is meant for.
const (
	MethodSubmit      = "/dnsd.DynamicDNS/Submit"
	MethodTokenCreate = "/dnsd.ACMETokens/Create"
	MethodTokenRevoke = "/dnsd.ACMETokens/Revoke"
	MethodTokenList   = "/dnsd.ACMETokens/List"
)

// SignatureNamespace is the SSHSIG namespace of a request to dnsd. It keeps a
// signature made for another purpose with the same key from being a request,
// and a request from being anything else.
const SignatureNamespace = "dnsd-request-v1@go-net-dns.github.io"

// nonceSize is the number of random bytes in a nonce.
const nonceSize = 16

// The reasons a Proof is refused before its signature is looked at.
var (
	ErrNoProof  = errors.New("the request carries no time and nonce")
	ErrBadNonce = errors.New("the nonce is not the unpadded base64url form of 16 bytes")
)

// Proof is what makes a signed request good for one use, at one server, around
// one moment. All of it is covered by the signature.
type Proof struct {
	// Server is the name the client checked the server's certificate against.
	// It is empty when the connection is not encrypted.
	Server string `json:"server"`
	// Time is when the request was signed, in milliseconds since 1970 UTC.
	Time int64 `json:"time"`
	// Nonce is the unpadded base64url form of 16 random bytes.
	Nonce string `json:"nonce"`
}

// NewProof returns a Proof for server, signed at now, with a fresh nonce.
func NewProof(server string, now time.Time) *Proof {
	nonce := make([]byte, nonceSize)
	rand.Read(nonce) // never fails: crypto/rand ends the program instead
	return &Proof{
		Server: server,
		Time:   now.UnixMilli(),
		Nonce:  base64.RawURLEncoding.EncodeToString(nonce),
	}
}

// Check reports whether p is there and its nonce is well formed. It does not
// compare the time, the server or the nonce with anything.
func (p *Proof) Check() error {
	if p == nil {
		return ErrNoProof
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(p.Nonce)
	if err != nil || len(raw) != nonceSize || len(p.Nonce) != base64.RawURLEncoding.EncodedLen(nonceSize) {
		return ErrBadNonce
	}
	return nil
}

// signedMessage returns the bytes to sign for a call of method with fields, in
// the form OpenSSH's PROTOCOL.sshsig gives. Every part has its length in front,
// so two different requests never give the same bytes.
func (p *Proof) signedMessage(method string, fields ...string) (string, error) {
	if err := p.Check(); err != nil {
		return "", err
	}
	message := ssh.Marshal(struct {
		Method string
		Server string
		Time   uint64
		Nonce  string
	}{method, p.Server, uint64(p.Time), p.Nonce})
	for _, field := range fields {
		message = append(message, ssh.Marshal(struct{ Field string }{field})...)
	}
	hash := sha512.Sum512(message)
	return string(ssh.Marshal(struct {
		Magic     [6]byte
		Namespace string
		Reserved  string
		Algorithm string
		Hash      []byte
	}{[6]byte{'S', 'S', 'H', 'S', 'I', 'G'}, SignatureNamespace, "", "sha512", hash[:]})), nil
}

// SignedMessage returns the bytes the signature of r covers.
func (r DynamicSubmitRequest) SignedMessage() (string, error) {
	return r.Proof.signedMessage(MethodSubmit, r.PayloadHCL)
}

// SignedMessage returns the bytes the signature of r covers.
func (r AcmeTokenCreateRequest) SignedMessage() (string, error) {
	return r.Proof.signedMessage(MethodTokenCreate, r.FQDN)
}

// SignedMessage returns the bytes the signature of r covers.
func (r AcmeTokenRevokeRequest) SignedMessage() (string, error) {
	return r.Proof.signedMessage(MethodTokenRevoke, r.FQDN, r.Token)
}

// SignedMessage returns the bytes the signature of r covers.
func (r AcmeTokenListRequest) SignedMessage() (string, error) {
	return r.Proof.signedMessage(MethodTokenList)
}
