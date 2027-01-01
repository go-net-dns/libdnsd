package libdnsd

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// SignString chooses the signing method based on the parameters.
func SignString(signed string, privateKeyPath string, useAgent bool) (string, string, error) {
	if strings.TrimSpace(privateKeyPath) != "" {
		return SignPayloadWithPrivateKey(privateKeyPath, signed)
	}
	if !useAgent {
		return "", "", fmt.Errorf("no private key provided and ssh-agent usage disabled")
	}
	return SignPayloadWithAgent(signed)
}

// sign signs payload with signer. A plain Sign with an RSA key uses SHA-1, so
// RSA keys and certificates are asked for rsa-sha2-256 (RFC 8332, section 3).
func sign(signer ssh.Signer, payload string) (*ssh.Signature, error) {
	switch signer.PublicKey().Type() {
	case ssh.KeyAlgoRSA, ssh.CertAlgoRSAv01:
		if s, ok := signer.(ssh.AlgorithmSigner); ok {
			return s.SignWithAlgorithm(rand.Reader, []byte(payload), ssh.KeyAlgoRSASHA256)
		}
	}
	return signer.Sign(rand.Reader, []byte(payload))
}

// SignPayloadWithPrivateKey signs a payload with an SSH private key. It returns
// the public key as an authorized_keys line, and the base64 of the signature in
// its SSH encoding: the algorithm name, then the signature blob (RFC 4253,
// section 6.6). dnsd reads the algorithm from there.
func SignPayloadWithPrivateKey(privateKeyPath string, payload string) (string, string, error) {
	if err := refuseFramed(payload); err != nil {
		return "", "", err
	}
	keyData, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return "", "", fmt.Errorf("failed to read private key %s: %w", privateKeyPath, err)
	}
	signer, err := ssh.ParsePrivateKey(keyData)
	if err != nil {
		return "", "", fmt.Errorf("failed to parse private key %s: %w", privateKeyPath, err)
	}
	sig, err := sign(signer, payload)
	if err != nil {
		return "", "", fmt.Errorf("failed to sign payload with private key %s: %w", privateKeyPath, err)
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	sigRaw := ssh.Marshal(sig)
	return pub, base64.StdEncoding.EncodeToString(sigRaw), nil
}

// SignPayloadWithAgent signs a payload using the first available key in the
// ssh-agent. It returns the same values as SignPayloadWithPrivateKey.
func SignPayloadWithAgent(payload string) (string, string, error) {
	if err := refuseFramed(payload); err != nil {
		return "", "", err
	}
	sock := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK"))
	if sock == "" {
		return "", "", fmt.Errorf("SSH_AUTH_SOCK is not set")
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return "", "", fmt.Errorf("failed to connect to ssh-agent: %w", err)
	}
	defer conn.Close()
	agentClient := agent.NewClient(conn)
	signers, err := agentClient.Signers()
	if err != nil {
		return "", "", fmt.Errorf("failed to list ssh-agent signers: %w", err)
	}
	if len(signers) == 0 {
		return "", "", fmt.Errorf("ssh-agent has no loaded keys")
	}
	signer := signers[0]
	sig, err := sign(signer, payload)
	if err != nil {
		return "", "", fmt.Errorf("failed to sign payload with ssh-agent key: %w", err)
	}
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	sigRaw := ssh.Marshal(sig)
	return pub, base64.StdEncoding.EncodeToString(sigRaw), nil
}
