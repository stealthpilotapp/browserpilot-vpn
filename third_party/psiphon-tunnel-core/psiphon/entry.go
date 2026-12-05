// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package psiphon

import (
	"context"
	"net"
	"strconv"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/errors"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/prng"
)

// Entry carries every socket a controller opens for itself through one
// outside hop (a SOCKS5 server), so that nothing of the controller reaches
// its servers from this host directly. Local patch, see PATCHED.md.
//
// Names are resolved by LookupIP on the far side of the hop; the controller's
// own resolver, which talks UDP to the host's DNS servers, is never used.
type Entry struct {
	DialTCP      func(ctx context.Context, addr string) (net.Conn, error)
	ListenPacket func(ctx context.Context) (net.PacketConn, error)
	LookupIP     func(ctx context.Context, host string) ([]net.IP, error)
}

// entryTCPDial is tcpDial through config.Entry.
func entryTCPDial(ctx context.Context, addr string, config *DialConfig) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errors.Trace(err)
	}
	ipAddrs, err := config.Entry.LookupIP(ctx, host)
	if err != nil {
		return nil, errors.Trace(err)
	}
	if len(ipAddrs) < 1 {
		return nil, errors.TraceNew("no IP address")
	}
	lastErr := errors.TraceNew("unknown error")
	for _, index := range prng.Perm(len(ipAddrs)) {
		conn, err := config.Entry.DialTCP(ctx, net.JoinHostPort(ipAddrs[index].String(), port))
		if err != nil {
			lastErr = errors.Trace(err)
			continue
		}
		return &TCPConn{Conn: conn}, nil
	}
	return nil, lastErr
}

// pickUDPAddr chooses the IP address to send to among those a name resolved
// to, and the network ("udp4" or "udp6") it belongs to.
func pickUDPAddr(network string, ipAddrs []net.IP) (net.IP, string, error) {
	if network == "udp" {
		ipAddr := ipAddrs[prng.Intn(len(ipAddrs))]
		if ipAddr.To4() == nil {
			return ipAddr, "udp6", nil
		}
		return ipAddr, "udp4", nil
	}
	// "udp4" or "udp6" was specified, so pick from either IPv4 or IPv6
	// candidates. Don't shuffle or otherwise mutate the slice.
	for _, i := range prng.Perm(len(ipAddrs)) {
		if (network == "udp6") == (ipAddrs[i].To4() == nil) {
			return ipAddrs[i], network, nil
		}
	}
	return nil, "", errors.TraceNew("no IP address for network")
}

// NewPacketConn is NewUDPConn for callers that can use any net.PacketConn:
// with config.Entry set the socket is a UDP association of the entry, else it
// is the *net.UDPConn NewUDPConn makes.
//
// Through an entry only unconnected sockets (dial false, no laddr) are
// supported, which is what QUIC needs.
func NewPacketConn(
	ctx context.Context,
	network string,
	dial bool,
	laddr string,
	raddr string,
	config *DialConfig) (net.PacketConn, *net.UDPAddr, error) {

	if config.Entry == nil {
		udpConn, remoteAddr, err := NewUDPConn(ctx, network, dial, laddr, raddr, config)
		if err != nil {
			return nil, nil, err
		}
		return udpConn, remoteAddr, nil
	}

	if config.CustomDialer != nil {
		return nil, nil, errors.TraceNew("unexpected DialConfig.CustomDialer")
	}
	switch network {
	case "udp", "udp4", "udp6":
	default:
		return nil, nil, errors.TraceNew("invalid network")
	}
	if dial || laddr != "" {
		return nil, nil, errors.TraceNew("connected or bound UDP sockets are not supported through an entry")
	}
	host, strPort, err := net.SplitHostPort(raddr)
	if err != nil {
		return nil, nil, errors.Trace(err)
	}
	port, err := strconv.Atoi(strPort)
	if err != nil {
		return nil, nil, errors.Trace(err)
	}
	if port <= 0 || port >= 65536 {
		return nil, nil, errors.Tracef("invalid destination port: %d", port)
	}
	ipAddrs, err := config.Entry.LookupIP(ctx, host)
	if err != nil {
		return nil, nil, errors.Trace(err)
	}
	if len(ipAddrs) < 1 {
		return nil, nil, errors.TraceNew("no IP address")
	}
	ipAddr, _, err := pickUDPAddr(network, ipAddrs)
	if err != nil {
		return nil, nil, err
	}
	packetConn, err := config.Entry.ListenPacket(ctx)
	if err != nil {
		return nil, nil, errors.Trace(err)
	}
	if config.ResolvedIPCallback != nil {
		config.ResolvedIPCallback(ipAddr.String())
	}
	return packetConn, &net.UDPAddr{IP: ipAddr, Port: port}, nil
}
