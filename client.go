package libdnsd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

// defaultTimeout bounds a call whose context has no deadline.
const defaultTimeout = 30 * time.Second

// ErrPlaintextWithTLS is returned by a Client that is told both to encrypt and
// not to.
var ErrPlaintextWithTLS = errors.New("a CA file or a server name has no use on an unencrypted connection")

// Client sends signed requests to the gRPC server of dnsd. The connection is
// encrypted and the server's certificate checked, unless Plaintext is set.
type Client struct {
	// Target is the address of the server, as host:port.
	Target string
	// CAFile holds, in PEM, the authorities that may have signed the server's
	// certificate. The system's are used when it is empty.
	CAFile string
	// ServerName is the name the server's certificate must carry. The host of
	// Target is used when it is empty.
	ServerName string
	// Plaintext turns encryption off. Anyone on the path can then read the
	// requests and the tokens in the answers, and answer in the server's place.
	Plaintext bool

	// PrivateKeyPath is the SSH key that signs the requests.
	PrivateKeyPath string
	// UseAgent lets ssh-agent sign them when PrivateKeyPath is empty.
	UseAgent bool
}

// Submit sends a dynamic update.
func (c Client) Submit(ctx context.Context, payload string) (*DynamicSubmitResponse, error) {
	resp := new(DynamicSubmitResponse)
	err := c.call(ctx, MethodSubmit, resp, func(signer *requestSigner, proof *Proof) (any, error) {
		req := DynamicSubmitRequest{PayloadHCL: payload, PublicKey: signer.publicKey, Proof: proof}
		var err error
		req.PublicKey, req.Signature, err = c.sign(signer, req)
		return &req, err
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// CreateToken asks for an ACME token for fqdn.
func (c Client) CreateToken(ctx context.Context, fqdn string) (*AcmeTokenCreateResponse, error) {
	resp := new(AcmeTokenCreateResponse)
	err := c.call(ctx, MethodTokenCreate, resp, func(signer *requestSigner, proof *Proof) (any, error) {
		req := AcmeTokenCreateRequest{FQDN: fqdn, PublicKey: signer.publicKey, Proof: proof}
		var err error
		req.PublicKey, req.Signature, err = c.sign(signer, req)
		return &req, err
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// RevokeToken revokes an ACME token.
func (c Client) RevokeToken(ctx context.Context, token string) (*AcmeTokenRevokeResponse, error) {
	resp := new(AcmeTokenRevokeResponse)
	err := c.call(ctx, MethodTokenRevoke, resp, func(signer *requestSigner, proof *Proof) (any, error) {
		req := AcmeTokenRevokeRequest{Token: token, PublicKey: signer.publicKey, Proof: proof}
		var err error
		req.PublicKey, req.Signature, err = c.sign(signer, req)
		return &req, err
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// ListTokens lists the ACME tokens.
func (c Client) ListTokens(ctx context.Context) (*AcmeTokenListResponse, error) {
	resp := new(AcmeTokenListResponse)
	err := c.call(ctx, MethodTokenList, resp, func(signer *requestSigner, proof *Proof) (any, error) {
		req := AcmeTokenListRequest{PublicKey: signer.publicKey, Proof: proof}
		var err error
		req.PublicKey, req.Signature, err = c.sign(signer, req)
		return &req, err
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// sign returns the public key and the signature of req, which already names the
// public key of signer.
func (c Client) sign(signer *requestSigner, req interface{ SignedMessage() (string, error) }) (string, string, error) {
	message, err := req.SignedMessage()
	if err != nil {
		return "", "", err
	}
	signature, err := sign(signer.signer, message)
	if err != nil {
		return "", "", fmt.Errorf("failed to sign the request: %w", err)
	}
	return signer.publicKey, base64.StdEncoding.EncodeToString(ssh.Marshal(signature)), nil
}

// call connects, has build sign a request for that server, and sends it.
func (c Client) call(ctx context.Context, method string, resp any, build func(*requestSigner, *Proof) (any, error)) error {
	creds, server, err := c.transport()
	if err != nil {
		return err
	}
	transport := TransportTLS
	if c.Plaintext {
		transport = TransportPlaintext
		// Sign the name that a TLS client of the same target would sign.
		_, server, err = Client{Target: c.Target}.transport()
		if err != nil {
			return err
		}
	}
	// passthrough leaves the address to the dialer, as grpc.Dial did. The target
	// is read as a URL, where the % of an IPv6 zone has to be escaped.
	conn, err := grpc.NewClient("passthrough:///"+strings.ReplaceAll(c.Target, "%", "%25"),
		grpc.WithTransportCredentials(creds),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(jsonCodec{})),
	)
	if err != nil {
		return fmt.Errorf("failed to connect to %s: %w", c.Target, err)
	}
	defer conn.Close()

	signer, err := c.openSigner()
	if err != nil {
		return err
	}
	defer signer.close()

	req, err := build(signer, NewProof(server, transport, time.Now()))
	if err != nil {
		return err
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultTimeout)
		defer cancel()
	}
	if err := conn.Invoke(ctx, method, req, resp); err != nil {
		return fmt.Errorf("%s at %s failed: %w", method, c.Target, err)
	}
	return nil
}

// transport returns how to secure the connection, and the server name the
// certificate is checked against, or none without encryption.
func (c Client) transport() (credentials.TransportCredentials, string, error) {
	if c.Plaintext {
		if c.CAFile != "" || c.ServerName != "" {
			return nil, "", ErrPlaintextWithTLS
		}
		return insecure.NewCredentials(), "", nil
	}
	server := c.ServerName
	if server == "" {
		host, _, err := net.SplitHostPort(c.Target)
		if err != nil {
			return nil, "", fmt.Errorf("invalid server address %q: %w", c.Target, err)
		}
		server = host
	}
	server = strings.TrimSuffix(server, ".")
	if server == "" {
		return nil, "", fmt.Errorf("server address %q has no host to check the certificate against", c.Target)
	}
	server, err := canonicalHost(server)
	if err != nil {
		return nil, "", err
	}
	config := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: server}
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, "", fmt.Errorf("failed to read the CA file: %w", err)
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			return nil, "", fmt.Errorf("the CA file %s holds no certificate", c.CAFile)
		}
	}
	return credentials.NewTLS(config), server, nil
}

// canonicalHost returns the one form of host that is signed, so that a server
// can compare it with its own name: an IP address as netip writes it, without a
// zone, or a name in lower case.
func canonicalHost(host string) (string, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().WithZone("").String(), nil
	}
	name := []byte(host)
	for i, c := range name {
		if c >= 0x80 {
			return "", fmt.Errorf("server name %q is not ASCII: give its xn-- form", host)
		}
		if 'A' <= c && c <= 'Z' {
			name[i] = c + 'a' - 'A'
		}
	}
	if strings.HasSuffix(host, ".") {
		return "", fmt.Errorf("server name %q ends with more than one dot", host)
	}
	return string(name), nil
}
