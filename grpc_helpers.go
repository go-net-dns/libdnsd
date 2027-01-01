package libdnsd

import (
	"context"
	"encoding/json"
	"fmt"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// SubmitDynamicOverGRPC (shared) submits a dynamic request over gRPC
func SubmitDynamicOverGRPC(target string, req DynamicSubmitRequest) (*DynamicSubmitResponse, error) {
	conn, err := dialJSON(target)
	if err != nil {
		return nil, fmt.Errorf("failed to connect grpc target %s: %w", target, err)
	}
	defer conn.Close()

	resp := new(DynamicSubmitResponse)
	if err := conn.Invoke(context.Background(), "/dnsd.DynamicDNS/Submit", &req, resp); err != nil {
		return nil, fmt.Errorf("grpc submit failed: %w", err)
	}
	return resp, nil
}

// dialJSON connects to target with every call encoded by jsonCodec. The codec is
// forced on the connection, never registered: encoding.RegisterCodec writes a
// process-wide map and is only allowed during initialisation.
func dialJSON(target string) (*grpc.ClientConn, error) {
	return grpc.Dial(
		target,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(jsonCodec{})),
	)
}

// jsonCodec implements grpc encoding.Codec using encoding/json
type jsonCodec struct{}

func (jsonCodec) Marshal(v interface{}) ([]byte, error) {
	return json.Marshal(v)
}

func (jsonCodec) Unmarshal(data []byte, v interface{}) error {
	return json.Unmarshal(data, v)
}

func (jsonCodec) Name() string {
	return "json"
}

func CreateACMETokenOverGRPC(target string, req AcmeTokenCreateRequest) (*AcmeTokenCreateResponse, error) {
	conn, err := dialJSON(target)
	if err != nil {
		return nil, fmt.Errorf("failed to connect grpc target %s: %w", target, err)
	}
	defer conn.Close()
	resp := new(AcmeTokenCreateResponse)
	if err := conn.Invoke(context.Background(), "/dnsd.ACMETokens/Create", &req, resp); err != nil {
		return nil, fmt.Errorf("grpc acme token create failed: %w", err)
	}
	return resp, nil
}

func RevokeACMETokenOverGRPC(target string, req AcmeTokenRevokeRequest) (*AcmeTokenRevokeResponse, error) {
	conn, err := dialJSON(target)
	if err != nil {
		return nil, fmt.Errorf("failed to connect grpc target %s: %w", target, err)
	}
	defer conn.Close()
	resp := new(AcmeTokenRevokeResponse)
	if err := conn.Invoke(context.Background(), "/dnsd.ACMETokens/Revoke", &req, resp); err != nil {
		return nil, fmt.Errorf("grpc acme token revoke failed: %w", err)
	}
	return resp, nil
}

func ListACMETokensOverGRPC(target string, req AcmeTokenListRequest) (*AcmeTokenListResponse, error) {
	conn, err := dialJSON(target)
	if err != nil {
		return nil, fmt.Errorf("failed to connect grpc target %s: %w", target, err)
	}
	defer conn.Close()
	resp := new(AcmeTokenListResponse)
	if err := conn.Invoke(context.Background(), "/dnsd.ACMETokens/List", &req, resp); err != nil {
		return nil, fmt.Errorf("grpc acme token list failed: %w", err)
	}
	return resp, nil
}
