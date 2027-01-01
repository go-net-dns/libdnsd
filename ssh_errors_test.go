package libdnsd

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// wantSignError calls SignString and checks that it fails with want in its
// message and returns no key and no signature. A panic is reported as a failure.
func wantSignError(t *testing.T, path string, useAgent bool, want string) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Errorf("SignString panicked: %v, want an error with %q", r, want)
		}
	}()
	pub, sig, err := SignString("payload", path, useAgent)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("error %v, want one with %q", err, want)
	}
	if pub != "" || sig != "" {
		t.Errorf("got key %q and signature %q with an error", pub, sig)
	}
}

func TestSignString_KeyFileErrors(t *testing.T) {
	dir := t.TempDir()

	wantSignError(t, "", false, "ssh-agent usage disabled")
	wantSignError(t, filepath.Join(dir, "absent"), false, "failed to read private key")

	garbage := filepath.Join(dir, "garbage")
	if err := os.WriteFile(garbage, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantSignError(t, garbage, false, "failed to parse private key")
}

// Go reads an RSA key below 1024 bits but refuses to sign with it.
func TestSignString_KeyFileCannotSign(t *testing.T) {
	t.Setenv("GODEBUG", "rsa1024min=0")
	key, err := rsa.GenerateKey(rand.Reader, 512)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GODEBUG", "rsa1024min=1")
	path := filepath.Join(t.TempDir(), "small")
	block := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	wantSignError(t, path, false, "failed to sign payload with private key")
}

// brokenAgent is an ssh-agent that refuses to list its keys or to sign.
type brokenAgent struct {
	agent.Agent
	refuseList bool
}

func (a brokenAgent) List() ([]*agent.Key, error) {
	if a.refuseList {
		return nil, errors.New("refused")
	}
	return a.Agent.List()
}

func (a brokenAgent) Sign(ssh.PublicKey, []byte) (*ssh.Signature, error) {
	return nil, errors.New("refused")
}

func TestSignString_AgentErrors(t *testing.T) {
	t.Run("no socket", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", "")
		wantSignError(t, "", true, "SSH_AUTH_SOCK is not set")
	})
	t.Run("nobody listening", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "absent"))
		wantSignError(t, "", true, "failed to connect to ssh-agent")
	})
	t.Run("no keys", func(t *testing.T) {
		serveAgent(t, agent.NewKeyring())
		wantSignError(t, "", true, "ssh-agent has no loaded keys")
	})
	key := agent.AddedKey{PrivateKey: testKeys(t)[1].key}
	t.Run("list refused", func(t *testing.T) {
		serveAgent(t, brokenAgent{Agent: keyringWith(t, key), refuseList: true})
		wantSignError(t, "", true, "failed to list ssh-agent signers")
	})
	t.Run("sign refused", func(t *testing.T) {
		serveAgent(t, brokenAgent{Agent: keyringWith(t, key)})
		wantSignError(t, "", true, "failed to sign payload with ssh-agent key")
	})
}
