# libdnsd

Shared helper library for the `dnsd` and `dnsctl` projects.

- Provides SSH signing helpers, ACME token helpers, name normalization utilities, and gRPC helper functions.
- Intended to be imported by `github.com/go-net-dns/dnsd` and `github.com/go-net-dns/dnsctl`.

## Sending requests

`Client` sends the four requests of `dnsd`:

```go
client := libdnsd.Client{
	Target:         "dnsd.example.com:50051",
	CAFile:         "/etc/dnsd/ca.pem", // empty: the system's authorities
	PrivateKeyPath: "/home/user/.ssh/id_ed25519",
}
answer, err := client.Submit(ctx, payload)
```

- The connection uses TLS 1.3, and the server's certificate must be valid for
  the host of `Target`, or for `ServerName` when it is set. Nothing is sent to
  a server that fails this check. For a private deployment, prefer `CAFile`: it
  trusts your authority only, not every public one.
- `Plaintext: true` turns encryption off. It is never chosen for you, and it is
  refused together with `CAFile` or `ServerName`.
- Each signature covers the method, the server's name, whether the connection
  is encrypted, the time, a random number used once, the public key, and every
  field of the request. The signed bytes have the form of OpenSSH's
  `PROTOCOL.sshsig`, with the namespace `dnsd-request-v1@go-net-dns.github.io`.
- The signed server name is the host the client was given, in lower case and
  without its final dot. An IP address is written in its usual short form,
  without a zone. A name with other characters than ASCII must be given in its
  `xn--` form.
- Without a deadline in `ctx`, a request gets 30 seconds.

A server checks a request in these steps:

1. call `SignedMessage()`, which also calls `Proof.Check`;
2. compare the server name with its own configured names, without regard to
   case, and the transport with the one the request came by;
3. compare the time with its clock;
4. check that the public key is authorised, and verify the signature over the
   bytes of step 1;
5. refuse a nonce it has already accepted.

The library does the first step. The others are the server's work.

**Before upgrading:** the older functions (`SubmitDynamicOverGRPC`,
`CreateACMETokenOverGRPC`, `RevokeACMETokenOverGRPC`, `ListACMETokensOverGRPC`)
work as before, without encryption. `Client` signs different bytes, so it needs
a `dnsd` that reads this form.

## Signatures

The signing helpers return the base64 of the whole SSH signature: the algorithm
name, then the signature blob (RFC 4253, section 6.6), which is what `dnsd`
reads. RSA keys sign with `rsa-sha2-256` (RFC 8332).

The older helpers sign the payload as it is, without a namespace. They refuse
one that starts with `SSHSIG`, the form `Client` signs.

The module path is `github.com/go-net-dns/libdnsd`. Versions from before the
move to this organisation declare `github.com/nano-container-linux/libdnsd`
and can only be required under that path.

See the source files for usage examples and API details.
