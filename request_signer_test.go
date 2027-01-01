package libdnsd

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh/agent"
	"google.golang.org/grpc"
	"google.golang.org/grpc/stats"
)

// waitFor fails the test when nothing comes from done soon enough.
func waitFor(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Errorf("%s was left open", what)
	}
}

func wantOpenSignerError(t *testing.T, c Client, want string) {
	t.Helper()
	signer, err := orPanic(c.openSigner)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error %v, want one with %q", err, want)
	}
	if signer != nil {
		t.Error("got a signer with an error")
	}
}

func TestOpenSignerErrors(t *testing.T) {
	t.Run("no key", func(t *testing.T) {
		wantOpenSignerError(t, Client{}, "ssh-agent usage disabled")
	})
	t.Run("absent key", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "absent")
		wantOpenSignerError(t, Client{PrivateKeyPath: path}, "failed to read private key")
	})
	t.Run("unreadable key", func(t *testing.T) {
		path := writeFile(t, "garbage", []byte("not a key"))
		wantOpenSignerError(t, Client{PrivateKeyPath: path}, "failed to parse private key")
	})
	t.Run("no socket", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", "")
		wantOpenSignerError(t, Client{UseAgent: true}, "SSH_AUTH_SOCK is not set")
	})
	t.Run("nobody listening", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "absent"))
		wantOpenSignerError(t, Client{UseAgent: true}, "failed to connect to ssh-agent")
	})
	t.Run("list refused", func(t *testing.T) {
		hungUp := serveAgent(t, brokenAgent{Agent: agent.NewKeyring(), refuseList: true})
		wantOpenSignerError(t, Client{UseAgent: true}, "failed to list ssh-agent signers")
		waitFor(t, hungUp, "the connection to the agent")
	})
	t.Run("no loaded keys", func(t *testing.T) {
		hungUp := serveAgent(t, agent.NewKeyring())
		wantOpenSignerError(t, Client{UseAgent: true}, "ssh-agent has no loaded keys")
		waitFor(t, hungUp, "the connection to the agent")
	})
}

func TestClientReportsAFailedSignature(t *testing.T) {
	target, requests := startServer(t, nil)
	key := agent.AddedKey{PrivateKey: testKeys(t)[1].key}
	hungUp := serveAgent(t, brokenAgent{Agent: keyringWith(t, key)})
	c := Client{Target: target, Plaintext: true, UseAgent: true}
	_, err := orPanic(func() (*DynamicSubmitResponse, error) { return c.Submit(context.Background(), "payload") })
	if err == nil || !strings.Contains(err.Error(), "failed to sign the request") {
		t.Errorf("error %v, want a failed signature", err)
	}
	if len(requests) != 0 {
		t.Error("the request was sent without a signature")
	}
	waitFor(t, hungUp, "the connection to the agent")
}

// connEnds tells when a connection to the server has ended.
type connEnds chan struct{}

func (connEnds) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context   { return ctx }
func (connEnds) HandleRPC(context.Context, stats.RPCStats)                         {}
func (connEnds) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context { return ctx }
func (c connEnds) HandleConn(_ context.Context, s stats.ConnStats) {
	if _, ok := s.(*stats.ConnEnd); ok {
		c <- struct{}{}
	}
}

func TestClientClosesItsConnections(t *testing.T) {
	ended := make(connEnds, 8)
	target, _ := startServer(t, nil, grpc.StatsHandler(ended))
	hungUp := serveAgent(t, keyringWith(t, agent.AddedKey{PrivateKey: testKeys(t)[1].key}))
	c := Client{Target: target, Plaintext: true, UseAgent: true}
	if _, err := c.Submit(context.Background(), "payload"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, ended, "the connection to the server")
	waitFor(t, hungUp, "the connection to the agent")
}

func TestCanonicalHost(t *testing.T) {
	for _, c := range []struct{ host, want, err string }{
		{"dnsd.example.com", "dnsd.example.com", ""},
		{"DNSD.Example.COM", "dnsd.example.com", ""},
		{"XN--BCHER-KVA.example", "xn--bcher-kva.example", ""},
		{"192.0.2.1", "192.0.2.1", ""},
		{"::ffff:192.0.2.1", "192.0.2.1", ""},
		{"2001:DB8:0:0::1", "2001:db8::1", ""},
		{"fe80::1%eth0", "fe80::1", ""},
		{"bücher.example", "", "is not ASCII"},
		{"a.example.", "", "more than one dot"},
	} {
		got, err := canonicalHost(c.host)
		if got != c.want {
			t.Errorf("%q: got %q, want %q", c.host, got, c.want)
		}
		if c.err == "" && err != nil || c.err != "" && (err == nil || !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%q: error %v, want %q", c.host, err, c.err)
		}
	}
}

// The functions that sign a string as it is must not sign what a Client signs:
// the signature would be valid for a request nobody made.
func TestOldFunctionsRefuseTheSignedForm(t *testing.T) {
	path := keyFile(t)
	serveAgent(t, keyringWith(t, agent.AddedKey{PrivateKey: testKeys(t)[1].key}))
	for _, c := range []struct {
		name string
		sign func(payload string) (string, string, error)
	}{
		{"SignPayloadWithPrivateKey", func(p string) (string, string, error) { return SignPayloadWithPrivateKey(path, p) }},
		{"SignPayloadWithAgent", SignPayloadWithAgent},
		{"SignString with a file", func(p string) (string, string, error) { return SignString(p, path, false) }},
		{"SignString with an agent", func(p string) (string, string, error) { return SignString(p, "", true) }},
		{"BuildDynamicSubmitRequest", func(p string) (string, string, error) {
			r, err := BuildDynamicSubmitRequest(p, path, false)
			return r.PublicKey, r.Signature, err
		}},
	} {
		pub, sig, err := c.sign("SSHSIG and more")
		if !errors.Is(err, ErrFramedPayload) || pub != "" || sig != "" {
			t.Errorf("%s: got key %q, signature %q, error %v", c.name, pub, sig, err)
		}
		if _, sig, err := c.sign("a SSHSIG"); err != nil || sig == "" {
			t.Errorf("%s: an ordinary payload gives signature %q, error %v", c.name, sig, err)
		}
	}
}
