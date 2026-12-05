# sing-openvpn (patched copy)

Upstream: github.com/sagernet/sing-openvpn
v0.0.0-20260903200517-e060dda5b1f1, GPL-3.0 (see `LICENSE`).
The changes listed below were made by The BrowserPilot Authors in 2026.

This directory holds the whole upstream module (upstream ships no tests). The
module `github.com/sagernet/sing-openvpn` is replaced by this directory in WMVPN's
`go.mod`. `providers/lantern` is a separate module and
keeps the upstream copy: WMVPN does not use it.

## Patches

### `control_channel.go`, `proto/reliable.go`: event-driven control sender

Upstream's control-channel sender (`runSender`) polls the reliable layer every
100 ms for the life of the tunnel, asking whether a control packet needs a
retransmission or an acknowledgment. After the handshake the answer is almost
always no. That is fine for one tunnel, but with many tunnels in one
process the wake-ups alone cost a large share of a CPU core at idle.

Now the sender sleeps until the reliable state signals new work or the
nearest retransmission deadline arrives, the way OpenVPN's own event loop
wakes on `reliable_send_timeout` (`reliable.c`). `proto/reliable.go` gained
the signal (`Wake`, sent on insert, on every incoming packet and on returned
acknowledgment ids) and the deadline computation (`NextWakeup`, the same
readiness rule `PacketsReadyToSend` uses, fast retransmit included). An
established tunnel's sender does not run at all. Acknowledgments that cannot be
built or written are retried after 100 ms instead of spinning.
`proto/reliable_wake_test.go` covers the state machine.

The wake-up stops its timer with a plain `timer.Stop()`. The pre-Go-1.23 idiom
`if !timer.Stop() { <-timer.C }` blocks forever under the timer semantics of
Go 1.23 and later when the timer has already fired and been read.

## Transport through an entry (no change here)

WMVPN reaches an OpenVPN server through a SOCKS5 entry with the module's own
`ClientTransportOptions.DialContext`. `client_session_tls.go` and
`client_session_static.go` use it for every socket of a client; the remote is
passed as `host:port` with the name unresolved, and the network is `tcp` or
`udp`. The module opens no other socket and resolves no name for a client, so
this needs no local change.

## Updating

Bump the version in the `require` line of `go.mod` and copy
`$(go env GOMODCACHE)/github.com/sagernet/sing-openvpn@<version>` here
(without `.git`). Check upstream's `runSender` first: if it no longer polls,
drop the patch above. Otherwise re-apply it and run
`go test github.com/sagernet/sing-openvpn/proto && go build ./...`.
