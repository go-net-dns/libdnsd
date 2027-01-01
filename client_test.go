package libdnsd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
)

// received is a request as the test server got it.
type received struct {
	method   string
	req      any
	timeLeft time.Duration // until the deadline the client gave
}

// startServer serves the methods of dnsd, over TLS when config is not nil, and
// returns its address and the requests it gets.
func startServer(t *testing.T, config *tls.Config, more ...grpc.ServerOption) (string, <-chan received) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan received, 8)
	options := []grpc.ServerOption{
		grpc.ForceServerCodec(jsonCodec{}),
		grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
			method, _ := grpc.MethodFromServerStream(stream)
			var req, resp any
			switch method {
			case MethodSubmit:
				req, resp = new(DynamicSubmitRequest), DynamicSubmitResponse{ID: "7"}
			case MethodTokenCreate:
				req, resp = new(AcmeTokenCreateRequest), AcmeTokenCreateResponse{Token: "secret"}
			case MethodTokenRevoke:
				req, resp = new(AcmeTokenRevokeRequest), AcmeTokenRevokeResponse{Revoked: true}
			case MethodTokenList:
				req, resp = new(AcmeTokenListRequest), AcmeTokenListResponse{Tokens: []ACMETokenEntry{{}}}
			default:
				return status.Error(codes.Unimplemented, method)
			}
			if err := stream.RecvMsg(req); err != nil {
				return err
			}
			deadline, _ := stream.Context().Deadline()
			requests <- received{method, req, time.Until(deadline)}
			if r, ok := req.(*DynamicSubmitRequest); ok && r.PayloadHCL == "refuse me" {
				return status.Error(codes.PermissionDenied, "not allowed")
			}
			return stream.SendMsg(resp)
		}),
	}
	if config != nil {
		options = append(options, grpc.Creds(credentials.NewTLS(config)))
	}
	srv := grpc.NewServer(append(options, more...)...)
	go srv.Serve(l)
	t.Cleanup(srv.Stop)
	return l.Addr().String(), requests
}

// testCA makes an authority and a certificate it signed for 127.0.0.1 and
// dnsd.example.com. It returns the authority's file and the server's settings.
func testCA(t *testing.T) (string, *tls.Config) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	caKey, key := newKey(), newKey()
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test authority"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    ca.NotBefore,
		NotAfter:     ca.NotAfter,
		DNSNames:     []string{"dnsd.example.com"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := writeFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return caFile, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: key}}}
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// keyFile returns the path of a new SSH key.
func keyFile(t *testing.T) string {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(testKeys(t)[1].key, "")
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, "key", pem.EncodeToMemory(block))
}

// clientCalls are the four calls of a Client.
var clientCalls = []struct {
	method string
	call   func(Client, context.Context) (any, error)
	resp   any
}{
	{MethodSubmit, func(c Client, ctx context.Context) (any, error) { return c.Submit(ctx, "payload") },
		&DynamicSubmitResponse{ID: "7"}},
	{MethodTokenCreate, func(c Client, ctx context.Context) (any, error) { return c.CreateToken(ctx, "a.example.com") },
		&AcmeTokenCreateResponse{Token: "secret"}},
	{MethodTokenRevoke, func(c Client, ctx context.Context) (any, error) { return c.RevokeToken(ctx, "secret") },
		&AcmeTokenRevokeResponse{Revoked: true}},
	{MethodTokenList, func(c Client, ctx context.Context) (any, error) { return c.ListTokens(ctx) },
		&AcmeTokenListResponse{Tokens: []ACMETokenEntry{{}}}},
}

// checkRequest checks what was sent, and its signature as dnsd does.
func checkRequest(t *testing.T, got received, method, server, transport string) {
	t.Helper()
	if got.method != method {
		t.Fatalf("method %q, want %q", got.method, method)
	}
	var proof *Proof
	var pub, sig, content, want string
	switch r := got.req.(type) {
	case *DynamicSubmitRequest:
		proof, pub, sig, content, want = r.Proof, r.PublicKey, r.Signature, r.PayloadHCL, "payload"
	case *AcmeTokenCreateRequest:
		proof, pub, sig, content, want = r.Proof, r.PublicKey, r.Signature, r.FQDN, "a.example.com"
	case *AcmeTokenRevokeRequest:
		proof, pub, sig, content, want = r.Proof, r.PublicKey, r.Signature, r.Token, "secret"
	case *AcmeTokenListRequest:
		proof, pub, sig = r.Proof, r.PublicKey, r.Signature
	}
	if content != want {
		t.Errorf("sent %q, want %q", content, want)
	}
	message, err := got.req.(signedRequest).SignedMessage()
	if err != nil {
		t.Fatal(err)
	}
	verifyAsServer(t, pub, sig, message)
	if proof.Server != server {
		t.Errorf("signed for server %q, want %q", proof.Server, server)
	}
	if proof.Transport != transport {
		t.Errorf("signed for transport %q, want %q", proof.Transport, transport)
	}
	if age := time.Since(time.UnixMilli(proof.Time)); age < -time.Second || age > time.Minute {
		t.Errorf("signed %v ago", age)
	}
}

func TestClientCalls(t *testing.T) {
	caFile, config := testCA(t)
	encrypted, encryptedRequests := startServer(t, config)
	plain, plainRequests := startServer(t, nil)
	key := keyFile(t)
	for _, c := range []struct {
		name      string
		client    Client
		requests  <-chan received
		server    string
		transport string
	}{
		{"host of the target", Client{Target: encrypted, CAFile: caFile, PrivateKeyPath: key}, encryptedRequests, "127.0.0.1", "tls"},
		{"server name", Client{Target: encrypted, CAFile: caFile, ServerName: "dnsd.example.com", PrivateKeyPath: key}, encryptedRequests, "dnsd.example.com", "tls"},
		{"final dot", Client{Target: encrypted, CAFile: caFile, ServerName: "dnsd.example.com.", PrivateKeyPath: key}, encryptedRequests, "dnsd.example.com", "tls"},
		{"capitals", Client{Target: encrypted, CAFile: caFile, ServerName: "DNSD.Example.COM", PrivateKeyPath: key}, encryptedRequests, "dnsd.example.com", "tls"},
		{"plaintext", Client{Target: plain, Plaintext: true, PrivateKeyPath: key}, plainRequests, "127.0.0.1", "plaintext"},
	} {
		for _, call := range clientCalls {
			t.Run(c.name+call.method, func(t *testing.T) {
				resp, err := call.call(c.client, t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(resp, call.resp) {
					t.Errorf("answer %+v, want %+v", resp, call.resp)
				}
				checkRequest(t, <-c.requests, call.method, c.server, c.transport)
			})
		}
	}
}

func TestClientSignsWithAgent(t *testing.T) {
	serveAgent(t, keyringWith(t, agent.AddedKey{PrivateKey: testKeys(t)[1].key}))
	target, requests := startServer(t, nil)
	if _, err := (Client{Target: target, Plaintext: true, UseAgent: true}).Submit(t.Context(), "payload"); err != nil {
		t.Fatal(err)
	}
	checkRequest(t, <-requests, MethodSubmit, "127.0.0.1", "plaintext")
}

func TestClientDeadline(t *testing.T) {
	target, requests := startServer(t, nil)
	client := Client{Target: target, Plaintext: true, PrivateKeyPath: keyFile(t)}
	if _, err := client.ListTokens(t.Context()); err != nil {
		t.Fatal(err)
	}
	if left := (<-requests).timeLeft; left <= 0 || left > defaultTimeout {
		t.Errorf("%v left without a deadline of our own, want at most %v", left, defaultTimeout)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*defaultTimeout)
	defer cancel()
	if _, err := client.ListTokens(ctx); err != nil {
		t.Fatal(err)
	}
	if left := (<-requests).timeLeft; left <= defaultTimeout {
		t.Errorf("%v left: the caller's deadline was shortened", left)
	}
}

// None of these servers may see a request: it could be read or used there.
func TestClientRefusesServer(t *testing.T) {
	caFile, config := testCA(t)
	otherCA, _ := testCA(t)
	old := config.Clone()
	old.MaxVersion = tls.VersionTLS12
	key := keyFile(t)
	for _, c := range []struct {
		name   string
		config *tls.Config
		client Client
		want   string
	}{
		{"another authority", config, Client{CAFile: otherCA}, "certificate"},
		{"the system's authorities", config, Client{}, "certificate"},
		{"another name", config, Client{CAFile: caFile, ServerName: "other.example.com"}, "other.example.com"},
		{"TLS 1.2", old, Client{CAFile: caFile}, "protocol version"},
		{"no TLS", nil, Client{CAFile: caFile}, "handshake"},
	} {
		t.Run(c.name, func(t *testing.T) {
			target, requests := startServer(t, c.config)
			c.client.Target, c.client.PrivateKeyPath = target, key
			resp, err := c.client.Submit(t.Context(), "payload")
			if err == nil || !strings.Contains(err.Error(), c.want) || resp != nil {
				t.Errorf("answer %v, error %v, want one about %q", resp, err, c.want)
			}
			if len(requests) != 0 {
				t.Error("the request was sent")
			}
		})
	}
}

func TestClientErrors(t *testing.T) {
	target, _ := startServer(t, nil)
	key := keyFile(t)
	missing := filepath.Join(t.TempDir(), "missing")
	for _, c := range []struct {
		name   string
		client Client
		want   string
	}{
		{"CA file without encryption", Client{Target: target, Plaintext: true, CAFile: "ca.pem", PrivateKeyPath: key}, ErrPlaintextWithTLS.Error()},
		{"server name without encryption", Client{Target: target, Plaintext: true, ServerName: "a", PrivateKeyPath: key}, ErrPlaintextWithTLS.Error()},
		{"no port", Client{Target: "dnsd.example.com", PrivateKeyPath: key}, `invalid server address "dnsd.example.com"`},
		{"no host", Client{Target: ":50051", PrivateKeyPath: key}, "has no host"},
		{"no host without encryption", Client{Target: ":50051", Plaintext: true, PrivateKeyPath: key}, "has no host"},
		{"only a dot", Client{Target: target, ServerName: ".", PrivateKeyPath: key}, "has no host"},
		{"two final dots", Client{Target: target, ServerName: "a..", PrivateKeyPath: key}, "more than one dot"},
		{"not ASCII", Client{Target: target, ServerName: "é.example.com", PrivateKeyPath: key}, "is not ASCII"},
		{"no CA file", Client{Target: target, CAFile: missing, PrivateKeyPath: key}, "failed to read the CA file"},
		{"empty CA file", Client{Target: target, CAFile: writeFile(t, "ca.pem", nil), PrivateKeyPath: key}, "holds no certificate"},
		{"unreadable target", Client{Target: "a\x7f:1", Plaintext: true, PrivateKeyPath: key}, "failed to connect to a\x7f:1"},
		{"no key", Client{Target: target, Plaintext: true, PrivateKeyPath: missing}, missing},
	} {
		for _, call := range clientCalls {
			t.Run(c.name+call.method, func(t *testing.T) {
				resp, err := orPanic(func() (any, error) { return call.call(c.client, t.Context()) })
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("error %v, want one with %q", err, c.want)
				}
				if !reflect.ValueOf(resp).IsNil() {
					t.Errorf("answer %+v beside the error", resp)
				}
			})
		}
	}
}

func TestClientSignsNothingWithoutAProof(t *testing.T) {
	client := Client{PrivateKeyPath: keyFile(t)}
	signer, err := client.openSigner()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := orPanic(func() ([2]string, error) {
		publicKey, signature, err := client.sign(signer, AcmeTokenListRequest{PublicKey: signer.publicKey})
		return [2]string{publicKey, signature}, err
	})
	if !errors.Is(err, ErrNoProof) || signed != [2]string{} {
		t.Errorf("key and signature %q, error %v, want only %v", signed, err, ErrNoProof)
	}
}

func TestClientReportsARefusal(t *testing.T) {
	target, _ := startServer(t, nil)
	_, err := Client{Target: target, Plaintext: true, PrivateKeyPath: keyFile(t)}.Submit(t.Context(), "refuse me")
	if status.Code(err) != codes.PermissionDenied || !strings.Contains(err.Error(), MethodSubmit+" at "+target) {
		t.Errorf("error %v, want the server's refusal with the method and the address", err)
	}
}
