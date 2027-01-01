package libdnsd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// verifyAsServer checks a public key and a signature the way dnsd does, and
// returns the algorithm named in the signature.
func verifyAsServer(t *testing.T, pub, sig64, payload string) string {
	t.Helper()
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		t.Fatalf("parse public key %q: %v", pub, err)
	}
	if cert, ok := key.(*ssh.Certificate); ok {
		key = cert.Key
	}
	raw, err := base64.StdEncoding.DecodeString(sig64)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(raw, &sig); err != nil {
		t.Fatalf("read signature: %v", err)
	}
	if err := key.Verify([]byte(payload), &sig); err != nil {
		t.Fatalf("verify signature: %v", err)
	}
	return sig.Format
}

type testKey struct {
	name   string
	key    crypto.Signer
	format string
}

func testKeys(t *testing.T) []testKey {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return []testKey{
		{"rsa", rsaKey, ssh.KeyAlgoRSASHA256},
		{"ed25519", edKey, ssh.KeyAlgoED25519},
		{"ecdsa", ecKey, ssh.KeyAlgoECDSA256},
	}
}

func TestSignPayloadWithPrivateKey_Verify(t *testing.T) {
	for _, k := range testKeys(t) {
		t.Run(k.name, func(t *testing.T) {
			block, err := ssh.MarshalPrivateKey(k.key, "")
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "key")
			if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
				t.Fatal(err)
			}
			pub, sig, err := SignPayloadWithPrivateKey(path, "test-payload")
			if err != nil {
				t.Fatal(err)
			}
			if got := verifyAsServer(t, pub, sig, "test-payload"); got != k.format {
				t.Errorf("signature algorithm %q, want %q", got, k.format)
			}
		})
	}
}

// keyringWith returns an in-memory ssh-agent holding one key.
func keyringWith(t *testing.T, key agent.AddedKey) agent.Agent {
	t.Helper()
	keyring := agent.NewKeyring()
	if err := keyring.Add(key); err != nil {
		t.Fatal(err)
	}
	return keyring
}

// serveAgent serves keyring on a socket and points SSH_AUTH_SOCK at it. It
// returns a channel that gets a value each time a client has hung up.
func serveAgent(t *testing.T, keyring agent.Agent) <-chan struct{} {
	t.Helper()
	hungUp := make(chan struct{}, 64)
	// Not t.TempDir: a Unix socket path is limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "agent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = agent.ServeAgent(keyring, conn)
				hungUp <- struct{}{}
			}()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)
	return hungUp
}

func TestSignPayloadWithAgent_Verify(t *testing.T) {
	for _, k := range testKeys(t) {
		t.Run(k.name, func(t *testing.T) {
			serveAgent(t, keyringWith(t, agent.AddedKey{PrivateKey: k.key}))
			pub, sig, err := SignPayloadWithAgent("test-payload")
			if err != nil {
				t.Fatal(err)
			}
			if got := verifyAsServer(t, pub, sig, "test-payload"); got != k.format {
				t.Errorf("signature algorithm %q, want %q", got, k.format)
			}
		})
	}
}

func TestSignPayloadWithAgent_Certificate(t *testing.T) {
	for _, k := range testKeys(t) {
		t.Run(k.name, func(t *testing.T) {
			signer, err := ssh.NewSignerFromSigner(k.key)
			if err != nil {
				t.Fatal(err)
			}
			cert := &ssh.Certificate{
				Key:             signer.PublicKey(),
				CertType:        ssh.UserCert,
				ValidPrincipals: []string{"user"},
				ValidBefore:     ssh.CertTimeInfinity,
			}
			if err := cert.SignCert(rand.Reader, signer); err != nil {
				t.Fatal(err)
			}
			serveAgent(t, keyringWith(t, agent.AddedKey{PrivateKey: k.key, Certificate: cert}))
			pub, sig, err := SignPayloadWithAgent("test-payload")
			if err != nil {
				t.Fatal(err)
			}
			if got := verifyAsServer(t, pub, sig, "test-payload"); got != k.format {
				t.Errorf("signature algorithm %q, want %q", got, k.format)
			}
		})
	}
}
