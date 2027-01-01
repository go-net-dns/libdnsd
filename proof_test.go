package libdnsd

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// testNonce is the form of sixteen zero bytes.
const testNonce = "AAAAAAAAAAAAAAAAAAAAAA"

// newTestSigner makes a throwaway key.
func newTestSigner(tb testing.TB) ssh.Signer {
	tb.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		tb.Fatal(err)
	}
	return signer
}

// authorizedKey is the key as a request carries it.
func authorizedKey(key ssh.PublicKey) string {
	return string(ssh.MarshalAuthorizedKey(key))
}

func TestNewProof(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_123)
	first := NewProof("dnsd.example.com", TransportTLS, now)
	if first.Server != "dnsd.example.com" || first.Transport != TransportTLS || first.Time != 1_800_000_000_123 {
		t.Errorf("proof = %+v", *first)
	}
	if err := first.Check(); err != nil {
		t.Errorf("a new proof is refused: %v", err)
	}

	// Every byte of the nonce is random, not only some of them.
	want, err := base64.RawURLEncoding.DecodeString(first.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	varies := make([]bool, len(want))
	for range 64 {
		raw, err := base64.RawURLEncoding.DecodeString(NewProof("", TransportTLS, now).Nonce)
		if err != nil || len(raw) != len(want) {
			t.Fatalf("nonce of %d bytes, %v", len(raw), err)
		}
		for i := range raw {
			varies[i] = varies[i] || raw[i] != want[i]
		}
	}
	for i, v := range varies {
		if !v {
			t.Errorf("byte %d of the nonce is always %#x", i, want[i])
		}
	}
}

// orPanic returns what f returns, or its panic as an error: the assertion then
// says which refusal is missing.
func orPanic[T any](f func() (T, error)) (value T, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return f()
}

func TestProofCheck(t *testing.T) {
	var missing *Proof
	if _, err := orPanic(func() (any, error) { return nil, missing.Check() }); !errors.Is(err, ErrNoProof) {
		t.Errorf("no proof: %v, want %v", err, ErrNoProof)
	}
	for _, transport := range []string{TransportTLS, TransportPlaintext} {
		if err := (&Proof{Transport: transport, Time: 1, Nonce: testNonce}).Check(); err != nil {
			t.Errorf("%s, first millisecond, sixteen zero bytes: %v", transport, err)
		}
	}
	for name, nonce := range map[string]string{
		"empty":                   "",
		"15 bytes":                base64.RawURLEncoding.EncodeToString(make([]byte, 15)),
		"17 bytes":                base64.RawURLEncoding.EncodeToString(make([]byte, 17)),
		"padded":                  testNonce + "==",
		"line feed inside":        testNonce[:4] + "\n" + testNonce[4:],
		"carriage return at end":  testNonce + "\r",
		"standard alphabet":       "+" + testNonce[1:],
		"bits set after the last": testNonce[:21] + "B",
	} {
		if err := (&Proof{Transport: TransportTLS, Time: 1, Nonce: nonce}).Check(); !errors.Is(err, ErrBadNonce) {
			t.Errorf("%s: %v, want %v", name, err, ErrBadNonce)
		}
	}
	for _, at := range []int64{0, -1, math.MinInt64} {
		if err := (&Proof{Transport: TransportTLS, Time: at, Nonce: testNonce}).Check(); !errors.Is(err, ErrBadTime) {
			t.Errorf("time %d: %v, want %v", at, err, ErrBadTime)
		}
	}
	for _, transport := range []string{"", "TLS", "tls ", "other"} {
		if err := (&Proof{Transport: transport, Time: 1, Nonce: testNonce}).Check(); !errors.Is(err, ErrBadTransport) {
			t.Errorf("transport %q: %v, want %v", transport, err, ErrBadTransport)
		}
	}
}

// sshString is a string as RFC 4251 writes it: its length, then its bytes.
func sshString(s string) string {
	return string(binary.BigEndian.AppendUint32(nil, uint32(len(s)))) + s
}

// The server may be written in another language: the bytes are built here by
// hand, from PROTOCOL.sshsig.
func TestSignedMessageForm(t *testing.T) {
	key := newTestSigner(t).PublicKey()
	req := AcmeTokenRevokeRequest{
		FQDN:      "a.example.com",
		Token:     "secret",
		PublicKey: authorizedKey(key),
		Proof:     &Proof{Server: "dnsd.example.com", Transport: TransportTLS, Time: 258, Nonce: testNonce},
	}
	got, err := req.SignedMessage()
	if err != nil {
		t.Fatal(err)
	}
	hash := sha512.Sum512([]byte(sshString("/dnsd.ACMETokens/Revoke") +
		sshString("dnsd.example.com") +
		sshString("tls") +
		"\x00\x00\x00\x00\x00\x00\x01\x02" +
		sshString(testNonce) +
		sshString(string(key.Marshal())) +
		sshString("a.example.com") +
		sshString("secret")))
	want := "SSHSIG" + sshString("dnsd-request-v1@go-net-dns.github.io") +
		sshString("") + sshString("sha512") + sshString(string(hash[:]))
	if got != want {
		t.Errorf("signed message\n got %q\nwant %q", got, want)
	}
}

type signedRequest interface{ SignedMessage() (string, error) }

func TestSignedMessageCoversEveryPart(t *testing.T) {
	signer := newTestSigner(t)
	key, otherKey := authorizedKey(signer.PublicKey()), authorizedKey(newTestSigner(t).PublicKey())
	cert := &ssh.Certificate{Key: signer.PublicKey(), CertType: ssh.UserCert, ValidPrincipals: []string{"a"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, newTestSigner(t)); err != nil {
		t.Fatal(err)
	}

	proof := Proof{Server: "dnsd.example.com", Transport: TransportTLS, Time: 1000, Nonce: testNonce}
	otherServer, otherTransport, otherTime, otherNonce := proof, proof, proof, proof
	otherServer.Server = ""
	otherTransport.Transport = TransportPlaintext
	otherTime.Time++
	otherNonce.Nonce = "B" + testNonce[1:]

	seen := map[string]string{}
	for name, req := range map[string]signedRequest{
		"submit":              DynamicSubmitRequest{PayloadHCL: "x", PublicKey: key, Proof: &proof},
		"submit, payload":     DynamicSubmitRequest{PayloadHCL: "y", PublicKey: key, Proof: &proof},
		"submit, key":         DynamicSubmitRequest{PayloadHCL: "x", PublicKey: otherKey, Proof: &proof},
		"create":              AcmeTokenCreateRequest{FQDN: "x", PublicKey: key, Proof: &proof},
		"create, name":        AcmeTokenCreateRequest{FQDN: "y", PublicKey: key, Proof: &proof},
		"create, server":      AcmeTokenCreateRequest{FQDN: "x", PublicKey: key, Proof: &otherServer},
		"create, transport":   AcmeTokenCreateRequest{FQDN: "x", PublicKey: key, Proof: &otherTransport},
		"create, time":        AcmeTokenCreateRequest{FQDN: "x", PublicKey: key, Proof: &otherTime},
		"create, nonce":       AcmeTokenCreateRequest{FQDN: "x", PublicKey: key, Proof: &otherNonce},
		"create, key":         AcmeTokenCreateRequest{FQDN: "x", PublicKey: otherKey, Proof: &proof},
		"create, certificate": AcmeTokenCreateRequest{FQDN: "x", PublicKey: authorizedKey(cert), Proof: &proof},
		"revoke by token":     AcmeTokenRevokeRequest{Token: "x", PublicKey: key, Proof: &proof},
		"revoke by name":      AcmeTokenRevokeRequest{FQDN: "x", PublicKey: key, Proof: &proof},
		"revoke, split 1, 2":  AcmeTokenRevokeRequest{FQDN: "x", Token: "yz", PublicKey: key, Proof: &proof},
		"revoke, split 2, 1":  AcmeTokenRevokeRequest{FQDN: "xy", Token: "z", PublicKey: key, Proof: &proof},
		"revoke, key":         AcmeTokenRevokeRequest{Token: "x", PublicKey: otherKey, Proof: &proof},
		"list":                AcmeTokenListRequest{PublicKey: key, Proof: &proof},
		"list, key":           AcmeTokenListRequest{PublicKey: otherKey, Proof: &proof},
	} {
		message, err := req.SignedMessage()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if other, ok := seen[message]; ok {
			t.Errorf("%q and %q are signed as the same bytes", name, other)
		}
		seen[message] = name
	}
}

func TestSignedMessageNeedsAProof(t *testing.T) {
	for name, req := range map[string]signedRequest{
		"submit": DynamicSubmitRequest{PayloadHCL: "x"},
		"create": AcmeTokenCreateRequest{FQDN: "x"},
		"revoke": AcmeTokenRevokeRequest{Token: "x"},
		"list":   AcmeTokenListRequest{},
	} {
		if message, err := orPanic(req.SignedMessage); !errors.Is(err, ErrNoProof) || message != "" {
			t.Errorf("%s: %q, %v, want %v", name, message, err, ErrNoProof)
		}
	}
	if _, err := orPanic(AcmeTokenListRequest{Proof: &Proof{Nonce: "x"}}.SignedMessage); !errors.Is(err, ErrBadNonce) {
		t.Errorf("bad nonce: %v, want %v", err, ErrBadNonce)
	}
}

func TestSignedMessageNeedsAReadableKey(t *testing.T) {
	proof := &Proof{Transport: TransportTLS, Time: 1, Nonce: testNonce}
	for _, key := range []string{"", "ssh-ed25519", "ssh-ed25519 AAAA"} {
		message, err := orPanic(AcmeTokenListRequest{PublicKey: key, Proof: proof}.SignedMessage)
		if err == nil || !strings.Contains(err.Error(), "the public key of the request cannot be read") || message != "" {
			t.Errorf("key %q: %q, %v", key, message, err)
		}
	}
}

// JSON replaces a byte that is not UTF-8: the server would check other bytes
// than those signed.
func TestSignedMessageRefusesWhatJSONWouldChange(t *testing.T) {
	const bad = "a\xff"
	key := authorizedKey(newTestSigner(t).PublicKey())
	proof := Proof{Transport: TransportTLS, Time: 1, Nonce: testNonce}
	badServer := proof
	badServer.Server = bad
	for name, req := range map[string]signedRequest{
		"server":       AcmeTokenListRequest{PublicKey: key, Proof: &badServer},
		"payload":      DynamicSubmitRequest{PayloadHCL: bad, PublicKey: key, Proof: &proof},
		"create, name": AcmeTokenCreateRequest{FQDN: bad, PublicKey: key, Proof: &proof},
		"revoke, name": AcmeTokenRevokeRequest{FQDN: bad, PublicKey: key, Proof: &proof},
		"token":        AcmeTokenRevokeRequest{Token: bad, PublicKey: key, Proof: &proof},
	} {
		if message, err := req.SignedMessage(); !errors.Is(err, ErrNotUTF8) || message != "" {
			t.Errorf("%s: %q, %v, want %v", name, message, err, ErrNotUTF8)
		}
	}
}

// One nonce has one spelling: a server that remembers the text of those it has
// seen cannot be given the same one twice.
func FuzzProofCheck(f *testing.F) {
	for _, nonce := range []string{testNonce, "", testNonce + "\n", testNonce[:21] + "B", testNonce + "=="} {
		f.Add(nonce)
	}
	f.Fuzz(func(t *testing.T, nonce string) {
		raw, err := base64.RawURLEncoding.DecodeString(nonce)
		want := err == nil && len(raw) == nonceSize && base64.RawURLEncoding.EncodeToString(raw) == nonce
		if got := (&Proof{Transport: TransportTLS, Time: 1, Nonce: nonce}).Check() == nil; got != want {
			t.Errorf("nonce %q accepted: %v, want %v", nonce, got, want)
		}
	})
}

func FuzzSignedMessage(f *testing.F) {
	key := authorizedKey(newTestSigner(f).PublicKey())
	f.Add("s", int64(1), "ab", "c", "s", int64(1), "a", "bc")
	f.Add("s", int64(-1), "", "", "", int64(1), "s", "")
	f.Add("s", int64(1), "\xff", "", "s", int64(1), "\xfe", "")
	f.Fuzz(func(t *testing.T, server1 string, time1 int64, fqdn1, token1, server2 string, time2 int64, fqdn2, token2 string) {
		sign := func(server string, at int64, fqdn, token string) (string, bool) {
			message, err := AcmeTokenRevokeRequest{
				FQDN: fqdn, Token: token, PublicKey: key,
				Proof: &Proof{Server: server, Transport: TransportTLS, Time: at, Nonce: testNonce},
			}.SignedMessage()
			valid := at > 0 && utf8.ValidString(server) && utf8.ValidString(fqdn) && utf8.ValidString(token)
			if (err == nil) != valid {
				t.Errorf("server %q, time %d, name %q, token %q: %v", server, at, fqdn, token, err)
			}
			return message, err == nil
		}
		a, okA := sign(server1, time1, fqdn1, token1)
		b, okB := sign(server2, time2, fqdn2, token2)
		if !okA || !okB {
			return
		}
		same := server1 == server2 && time1 == time2 && fqdn1 == fqdn2 && token1 == token2
		if (a == b) != same {
			t.Errorf("same bytes: %v, same request: %v", a == b, same)
		}
	})
}
