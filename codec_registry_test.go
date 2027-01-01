package libdnsd

import (
	"net"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/status"
)

// gRPC allows encoding.RegisterCodec during initialisation only: it writes an
// unguarded, process-wide map. The helpers force their codec on the connection
// instead, so calling them, even concurrently, must leave that map alone.
func TestHelpersDoNotRegisterACodec(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	// No service is registered: every call reaches the server and is answered
	// Unimplemented.
	srv := grpc.NewServer(grpc.ForceServerCodec(jsonCodec{}))
	go srv.Serve(lis)
	defer srv.Stop()
	target := lis.Addr().String()

	calls := map[string]func() error{
		"SubmitDynamicOverGRPC": func() error {
			_, err := SubmitDynamicOverGRPC(target, DynamicSubmitRequest{})
			return err
		},
		"CreateACMETokenOverGRPC": func() error {
			_, err := CreateACMETokenOverGRPC(target, AcmeTokenCreateRequest{})
			return err
		},
		"RevokeACMETokenOverGRPC": func() error {
			_, err := RevokeACMETokenOverGRPC(target, AcmeTokenRevokeRequest{})
			return err
		},
		"ListACMETokensOverGRPC": func() error {
			_, err := ListACMETokensOverGRPC(target, AcmeTokenListRequest{})
			return err
		},
	}

	var wg sync.WaitGroup
	for name, call := range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := call(); status.Code(err) != codes.Unimplemented {
				t.Errorf("%s: got %v, want an Unimplemented answer from the server", name, err)
			}
		}()
	}
	wg.Wait()

	if c := encoding.GetCodec(jsonCodec{}.Name()); c != nil {
		t.Errorf("a helper registered %T in gRPC's process-wide codec map", c)
	}
}
