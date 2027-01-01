package libdnsd

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"time"
)

// testNonce is the form of sixteen zero bytes.
const testNonce = "AAAAAAAAAAAAAAAAAAAAAA"

func TestNewProof(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_123)
	a, b := NewProof("dnsd.example.com", now), NewProof("dnsd.example.com", now)
	if a.Server != "dnsd.example.com" || a.Time != 1_800_000_000_123 {
		t.Errorf("proof = %+v", *a)
	}
	if err := a.Check(); err != nil {
		t.Errorf("a new proof is refused: %v", err)
	}
	if a.Nonce == b.Nonce {
		t.Errorf("two proofs share the nonce %q", a.Nonce)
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
	if err := (&Proof{Nonce: testNonce}).Check(); err != nil {
		t.Errorf("sixteen zero bytes: %v", err)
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
		if err := (&Proof{Nonce: nonce}).Check(); !errors.Is(err, ErrBadNonce) {
			t.Errorf("%s: %v, want %v", name, err, ErrBadNonce)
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
	req := AcmeTokenRevokeRequest{
		FQDN:  "a.example.com",
		Token: "secret",
		Proof: &Proof{Server: "dnsd.example.com", Time: 258, Nonce: testNonce},
	}
	got, err := req.SignedMessage()
	if err != nil {
		t.Fatal(err)
	}
	hash := sha512.Sum512([]byte(sshString("/dnsd.ACMETokens/Revoke") +
		sshString("dnsd.example.com") +
		"\x00\x00\x00\x00\x00\x00\x01\x02" +
		sshString(testNonce) +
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
	proof := Proof{Server: "dnsd.example.com", Time: 1000, Nonce: testNonce}
	otherServer, otherTime, otherNonce := proof, proof, proof
	otherServer.Server = ""
	otherTime.Time++
	otherNonce.Nonce = "B" + testNonce[1:]

	seen := map[string]string{}
	for name, req := range map[string]signedRequest{
		"submit":             DynamicSubmitRequest{PayloadHCL: "x", Proof: &proof},
		"submit, payload":    DynamicSubmitRequest{PayloadHCL: "y", Proof: &proof},
		"create":             AcmeTokenCreateRequest{FQDN: "x", Proof: &proof},
		"create, name":       AcmeTokenCreateRequest{FQDN: "y", Proof: &proof},
		"create, server":     AcmeTokenCreateRequest{FQDN: "x", Proof: &otherServer},
		"create, time":       AcmeTokenCreateRequest{FQDN: "x", Proof: &otherTime},
		"create, nonce":      AcmeTokenCreateRequest{FQDN: "x", Proof: &otherNonce},
		"revoke by token":    AcmeTokenRevokeRequest{Token: "x", Proof: &proof},
		"revoke by name":     AcmeTokenRevokeRequest{FQDN: "x", Proof: &proof},
		"revoke, split 1, 2": AcmeTokenRevokeRequest{FQDN: "x", Token: "yz", Proof: &proof},
		"revoke, split 2, 1": AcmeTokenRevokeRequest{FQDN: "xy", Token: "z", Proof: &proof},
		"list":               AcmeTokenListRequest{Proof: &proof},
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
	if _, err := (AcmeTokenListRequest{Proof: &Proof{Nonce: "x"}}).SignedMessage(); !errors.Is(err, ErrBadNonce) {
		t.Errorf("bad nonce: %v, want %v", err, ErrBadNonce)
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
		if got := (&Proof{Nonce: nonce}).Check() == nil; got != want {
			t.Errorf("nonce %q accepted: %v, want %v", nonce, got, want)
		}
	})
}

func FuzzSignedMessage(f *testing.F) {
	f.Add("s", int64(1), "ab", "c", "s", int64(1), "a", "bc")
	f.Add("s", int64(-1), "", "", "", int64(-1), "s", "")
	f.Fuzz(func(t *testing.T, server1 string, time1 int64, fqdn1, token1, server2 string, time2 int64, fqdn2, token2 string) {
		a, err := AcmeTokenRevokeRequest{FQDN: fqdn1, Token: token1, Proof: &Proof{server1, time1, testNonce}}.SignedMessage()
		if err != nil {
			t.Fatal(err)
		}
		b, err := AcmeTokenRevokeRequest{FQDN: fqdn2, Token: token2, Proof: &Proof{server2, time2, testNonce}}.SignedMessage()
		if err != nil {
			t.Fatal(err)
		}
		same := server1 == server2 && time1 == time2 && fqdn1 == fqdn2 && token1 == token2
		if (a == b) != same {
			t.Errorf("same bytes: %v, same request: %v", a == b, same)
		}
	})
}
