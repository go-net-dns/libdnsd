# libdnsd

Shared helper library for the `dnsd` and `dnsctl` projects.

- Provides SSH signing helpers, ACME token helpers, name normalization utilities, and gRPC helper functions.
- Intended to be imported by `github.com/go-net-dns/dnsd` and `github.com/go-net-dns/dnsctl`.

The signing helpers return the base64 of the whole SSH signature: the algorithm
name, then the signature blob (RFC 4253, section 6.6), which is what `dnsd`
reads. RSA keys sign with `rsa-sha2-256` (RFC 8332).

The module path is `github.com/go-net-dns/libdnsd`. Versions from before the
move to this organisation declare `github.com/nano-container-linux/libdnsd`
and can only be required under that path.

See the source files for usage examples and API details.
