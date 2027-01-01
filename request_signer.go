package libdnsd

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// sshsigMagic starts every message that has the SSHSIG form.
const sshsigMagic = "SSHSIG"

// ErrFramedPayload is returned by the functions that sign a payload as it is,
// when the payload has the form of a signed request: the signature would be good
// for that request.
var ErrFramedPayload = errors.New("refusing to sign a payload that starts with " + sshsigMagic)

// refuseFramed reports whether payload could pass for a signed request.
func refuseFramed(payload string) error {
	if strings.HasPrefix(payload, sshsigMagic) {
		return ErrFramedPayload
	}
	return nil
}

// requestSigner signs requests with one key. The key is known before anything
// is signed, because the signature covers it.
type requestSigner struct {
	signer ssh.Signer
	// publicKey is the authorized_keys line of the key.
	publicKey string
	// close ends the connection to ssh-agent, if there is one.
	close func() error
}

func newRequestSigner(signer ssh.Signer, closeAgent func() error) *requestSigner {
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	return &requestSigner{signer: signer, publicKey: line, close: closeAgent}
}

// openSigner returns the signer c names: the private key, or the first key of
// ssh-agent. The caller closes it.
func (c Client) openSigner() (*requestSigner, error) {
	if strings.TrimSpace(c.PrivateKeyPath) != "" {
		data, err := os.ReadFile(c.PrivateKeyPath)
		if err != nil {
			return nil, fmt.Errorf("failed to read private key %s: %w", c.PrivateKeyPath, err)
		}
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("failed to parse private key %s: %w", c.PrivateKeyPath, err)
		}
		return newRequestSigner(signer, func() error { return nil }), nil
	}
	if !c.UseAgent {
		return nil, errors.New("no private key provided and ssh-agent usage disabled")
	}
	socket := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	if socket == "" {
		return nil, errors.New("SSH_AUTH_SOCK is not set")
	}
	conn, err := net.Dial("unix", socket)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to ssh-agent: %w", err)
	}
	signers, err := agent.NewClient(conn).Signers()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to list ssh-agent signers: %w", err)
	}
	if len(signers) == 0 {
		conn.Close()
		return nil, errors.New("ssh-agent has no loaded keys")
	}
	return newRequestSigner(signers[0], conn.Close), nil
}
