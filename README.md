# BrowserPilot VPN helper

[![test](https://github.com/stealthpilotapp/browserpilot-vpn/actions/workflows/test.yml/badge.svg)](https://github.com/stealthpilotapp/browserpilot-vpn/actions/workflows/test.yml)

WMVPN is the open-source VPN helper of [BrowserPilot](https://stealthpilot.app),
the antidetect browser for Mac by StealthPilot. It lets a profile go online through an OpenVPN server
or the Psiphon network. It runs as a separate process, opens a tunnel on
request and exposes it to the app as a local SOCKS5 proxy on `127.0.0.1`.

It is a separate executable because it links GPL-3.0 code
([psiphon-tunnel-core](https://github.com/Psiphon-Labs/psiphon-tunnel-core) and
[sing-openvpn](https://github.com/sagernet/sing-openvpn)), which the rest of
the app does not.

- **OpenVPN** runs in userspace: packets go to a gVisor TCP/IP stack inside the
  process, so no tun device and no root are needed. The server's routes and DNS
  are not applied to the machine. Outgoing TCP connections are opened the way
  macOS opens them.
- **Psiphon** is pinned to one server entry. The remote server list is
  disabled, so a dropped tunnel reconnects to the same server and never leaves
  through another one.
- An exit can reach its own server through another local SOCKS5 listener
  (`viaSocks`), with all of its traffic, TCP and UDP, going through it.
- Only public internet destinations are carried; loopback, private, link-local
  and similar ranges are refused.

## Build

Requires Go 1.26.0 (the `go` line of `go.mod`; a newer Go builds a different
binary). The app builds it for macOS on arm64:

```sh
GOTOOLCHAIN=go1.26.0 CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 \
  go build -buildvcs=false -trimpath \
  -tags PSIPHON_DISABLE_INPROXY,PSIPHON_DISABLE_QUIC,PSIPHON_DISABLE_GQUIC \
  -ldflags "-s -w" -o WMVPN .
```

## Check a release

The tag `vX.Y.Z` is the source of the WMVPN inside BrowserPilot X.Y.Z. To check
it, build the tag with the command above and compare the machine code with the
helper in the app. The app's copy carries the maker's code signature, which
changes the file's `shasum` but not its code, so hash the code section:

```sh
otool -tX WMVPN | shasum -a 256
otool -tX /Applications/BrowserPilot.app/Contents/MacOS/WMVPN | shasum -a 256
```

The two sums are equal when the app was built from that tag.

## Test

```sh
go vet ./...
go test ./...
```

The tests need no network and no privileges: they talk to in-process SOCKS5
servers and a userspace network stack.

## Protocol

The host app starts `WMVPN [--data DIR]` and speaks JSON lines: one request per
line on stdin, one answer or event per line on stdout. `--data` is a writable
folder for the Psiphon datastore. Log lines go to stderr. The process closes
every exit and ends when stdin closes.

Requests carry an integer `id`, which the answer repeats. Requests are served
concurrently, so answers may arrive in any order.

### `open`

```json
{"id": 1, "op": "open", "openvpn": {"config": "<.ovpn text>", "username": "", "password": ""}}
{"id": 2, "op": "open", "psiphon": {"serverEntry": "<server entry>"}, "probe": "example.com:443"}
```

Exactly one of `openvpn` and `psiphon` is set.

- `openvpn.username` and `openvpn.password` are used when the profile asks for
  `auth-user-pass` and has no inline login.
- `probe` (`host:port`) makes the exit prove itself with a TLS handshake before
  it is reported open. It is required for Psiphon and optional for OpenVPN. The
  certificate is not verified.
- `viaSocks` (`127.0.0.1:port`, loopback only) makes the exit reach its server
  through that SOCKS5 entry.

Answer:

```json
{"id": 1, "port": 51234}
{"id": 2, "error": "…", "reason": "proxy_unreachable"}
```

`port` is the local SOCKS5 port of the exit (TCP `CONNECT`; `UDP ASSOCIATE` for
OpenVPN; no authentication, so any process of the same Mac can use an exit
while it is open). `reason` is set when the exit itself failed; an
`error` without a `reason` means the request was malformed.

| `reason` | Meaning |
|---|---|
| `proxy_auth_failed` | the server refused the login |
| `proxy_unreachable` | the server did not answer in time |
| `tunnel_no_answer` | the tunnel came up but the probe got no answer through it |
| `entry_unreachable` | the `viaSocks` entry failed or refused |

### `close`

```json
{"id": 3, "op": "close", "port": 51234}
```

Closes the exit on that port. The answer is `{"id": 3}`.

### `down` event

```json
{"event": "down", "port": 51234, "reason": "openvpn_stopped"}
```

Sent once, without an `id`, when an open exit lost its server for good
(`openvpn_stopped`, `psiphon_stopped`, `psiphon_tunnel_lost`). It is not sent
for an exit the host app closed.

## Versions

Each tag `vX.Y.Z` holds the source of the WMVPN that ships in BrowserPilot
X.Y.Z; see [Check a release](#check-a-release).

## Reporting a problem

See [SECURITY.md](SECURITY.md).

## License

Copyright (C) 2026 The BrowserPilot Authors.

WMVPN is free software under the GNU General Public License, version 3 or (at
your option) any later version; see [LICENSE](LICENSE). Each source file says
so in its header.

Patched copies of the GPL libraries live in `third_party/`; each directory has
a `PATCHED.md` that lists exactly what was changed and why. Every module WMVPN
links and its licence are listed in [THIRD_PARTY.md](THIRD_PARTY.md).
