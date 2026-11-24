# wireguard-go cross-check of the handshake vectors

`run.sh` checks `tests/vectors/handshake_*.json` (made by `tools/refimpl/`)
against wireguard-go at the commit pinned in `go.mod`
(`b3bc704ef0ee21a36298601a9e1e5ff90377ac52`). The vectors' static keys, PSK,
ephemerals, sender indices and wall clock are injected. wireguard-go must then
produce the vector's handshake messages byte for byte, accept the vector's
messages, reach the same chaining key and hash after each message, and derive
the same transport keys. For the cookie vector, it must also accept the
cookie reply, decrypt the same cookie, and produce the retried initiation with
the same mac2.

How it works:

1. `go mod download` fetches the pinned module and verifies it against
   `go.sum`.
2. The source is copied to a temporary directory. `prepare/` makes three
   one-line edits where randomness and the clock enter the handshake
   (`newPrivateKey`, `randUint32`, `tai64n.Now`), each of which must match
   exactly once. It then adds two hook files and the test
   (`prepare/files/*.go.in`). TAI64N base and rounding, KDFs, AEAD, MACs and
   message layout stay wireguard-go's own.
3. `go test` runs the test inside that copy, under wireguard-go's own
   `go.sum`. The module cache is never modified.

Not checked here: the cookie value made from the responder's secret. Spec §2.4
and Linux (`cookie.c:113`) feed the source port big-endian. wireguard-go feeds
it little-endian (`conn/bind_std.go:114`, `netip.AddrPort.MarshalBinary`). Both
interoperate, since only the responder that made a cookie checks it. See
decision 0007.

CI runs this as the `xcheck` job, with Go from `tools/ci/install-go.sh`.
