# psiphon-tunnel-core (patched copy)

Upstream: github.com/Psiphon-Labs/psiphon-tunnel-core
v0.0.14-beta-ios.0.20260923173357-8c99823c60f1, GPL-3.0 (see `LICENSE`).
The changes listed below were made by The BrowserPilot Authors in 2026.

This directory holds only what WMVPN builds: the `psiphon` package, all of
`psiphon/common` and the packages they import, without tests. The module
`github.com/Psiphon-Labs/psiphon-tunnel-core` is replaced by this directory in
WMVPN's `go.mod`.

## Patches

### `psiphon/utils.go`: no forced garbage collection

`DoGarbageCollection` does nothing. Upstream lowers the GC percent to 5 and
calls `debug.FreeOSMemory()` after every tunnel attempt and on many other
events. That suits a single tunnel on a phone; with many tunnels in one
process it makes garbage collection the main CPU cost. WMVPN sets its own GC
percent in `main.go`.

### New `psiphon/entry.go` and a hook in the dialers: every socket through one SOCKS5 hop

WMVPN can put another tunnel in front of a Psiphon exit, so the controller
must reach its server through a local SOCKS5 listener and nothing else.
`UpstreamProxyURL` is not enough: it carries TCP only, so QUIC-based tunnel
protocols would leave directly.

`Entry` (`DialTCP`, `ListenPacket`, `LookupIP`) is set in code as
`Config.Entry` and carried into every `DialConfig` (dial parameters,
untunneled dials, fronting, feedback). Files touched: `config.go`,
`controller.go`, `dialParameters.go`, `frontingDialParameters.go`,
`feedback.go`, `meekConn.go`, `tunnel.go`, `net.go`, `TCPConn.go`,
`UDPConn.go` and the new `entry.go`.

- `TCPConn.go`, `tcpDial`: with `DialConfig.Entry` it resolves names with
  `Entry.LookupIP` and connects with `Entry.DialTCP`. The controller's own
  resolver, `DeviceBinder` and the BPF program are not used. Meek, TLS-OSSH,
  Shadowsocks, OSSH, SSH and the TCP dials of tactics all go through it.
- `entry.go`, `NewPacketConn`: like `NewUDPConn`, for callers that take a
  `net.PacketConn`. With an entry the socket is a UDP association of the entry
  (unconnected only, which is what QUIC needs). `tunnel.go` (QUIC-OSSH) and
  `meekConn.go` (FRONTED-MEEK-QUIC) call it. `UDPConn.go` shares its address
  choice (`pickUDPAddr`); without an entry `NewPacketConn` behaves as
  `NewUDPConn` did.
- `dialParameters.go`: with an entry, a candidate that uses in-proxy or
  refraction networking (TapDance, Conjure) fails, because their sockets
  belong to other libraries; `net.go` refuses their UDP dial. WMVPN also
  restricts `LimitTunnelProtocols` to the remaining protocols.

Not changed and not reached by a WMVPN controller: `inproxy.go` (in-proxy
protocols only), `light.go` (`EnableLightProxyFallback`), and the remote server
list, upgrade download and DSL fetchers (disabled in WMVPN's configuration).

## Updating

Bump the version in the `require` line of `go.mod`, copy the same directories
from `$(go env GOMODCACHE)/github.com/!psiphon-!labs/psiphon-tunnel-core@<version>`
(without `*_test.go` and `testdata`), re-apply the patches above and check
that `go build ./...` passes with and without the build tags WMVPN uses.
