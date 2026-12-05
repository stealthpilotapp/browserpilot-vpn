// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// userStack is a TCP/IP stack (gVisor) inside this process, fed with the
// tunnel's IP packets. Outgoing packets are read with a context from the
// link endpoint's queue — no notification callbacks, so closing while the
// stack still sends (retransmits, FINs) is safe. (wireguard-go's netstack
// panics there: its callback writes to a channel it has closed.) Outgoing
// SYNs are sent as macOS sends them.
type userStack struct {
	mtu      int
	stack    *stack.Stack
	ep       *channel.Endpoint
	resolver *net.Resolver
	addr     netip.Addr                   // the address the relay pushed last
	dns      atomic.Pointer[[]netip.Addr] // its DNS servers
	ctx      context.Context
	cancel   context.CancelFunc
	syn      *macSYN
}

const nicID = 1

func newUserStack(addr netip.Addr, dns []netip.Addr, mtu int) (*userStack, error) {
	if !addr.Is4() {
		return nil, fmt.Errorf("userspace stack: want an IPv4 address, got %s", addr)
	}
	s := newGStack(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		HandleLocal:        true,
	})
	sack := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		s.Close()
		return nil, fmt.Errorf("userspace stack: SACK: %v", err)
	}
	// The largest receive buffer whose window scale is 6, as macOS's.
	buffer := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: tcp.DefaultReceiveBufferSize, Max: 65535 << macWindowScale}
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &buffer); err != nil {
		s.Close()
		return nil, fmt.Errorf("userspace stack: receive buffer: %v", err)
	}
	ep := channel.New(1024, uint32(mtu), "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		s.Close()
		return nil, fmt.Errorf("userspace stack: NIC: %v", err)
	}
	pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFromSlice(addr.AsSlice()).WithPrefix()}
	if err := s.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
		s.Close()
		return nil, fmt.Errorf("userspace stack: address: %v", err)
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nicID})

	ctx, cancel := context.WithCancel(context.Background())
	u := &userStack{mtu: mtu, stack: s, ep: ep, addr: addr, ctx: ctx, cancel: cancel, syn: newMacSYN()}
	u.dns.Store(&dns)
	// Go's own resolver, with every query sent through the tunnel to the
	// relay's DNS servers (whatever the host's resolv.conf names).
	var next atomic.Uint32
	u.resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		servers := *u.dns.Load()
		server := servers[int(next.Add(1)-1)%len(servers)]
		fa := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(server.AsSlice()), Port: 53}
		if network == "tcp" || network == "tcp4" {
			return gonet.DialContextTCP(ctx, s, fa, ipv4.ProtocolNumber)
		}
		return gonet.DialUDP(s, nil, &fa, ipv4.ProtocolNumber)
	}}
	return u, nil
}

// readdress takes the address and DNS servers a relay pushed on a new
// session. Some relays (SoftEther among them) lease another address on a
// reconnect, and packets from the old one go nowhere. Connections bound to
// the old address end; new ones use the new address.
func (u *userStack) readdress(addr netip.Addr, dns []netip.Addr) error {
	u.dns.Store(&dns)
	if addr == u.addr {
		return nil
	}
	if !addr.Is4() {
		return fmt.Errorf("userspace stack: want an IPv4 address, got %s", addr)
	}
	pa := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFromSlice(addr.AsSlice()).WithPrefix()}
	if err := u.stack.AddProtocolAddress(nicID, pa, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("userspace stack: address: %v", err)
	}
	_ = u.stack.RemoveAddress(nicID, tcpip.AddrFromSlice(u.addr.AsSlice()))
	u.addr = addr
	return nil
}

// read blocks for the next packet the stack sends into the tunnel.
func (u *userStack) read(buf []byte) (int, error) {
	pkt := u.ep.ReadContext(u.ctx)
	if pkt == nil {
		return 0, net.ErrClosed
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	n := copy(buf, view.AsSlice())
	return u.syn.shape(buf, n), nil
}

// write hands a packet from the tunnel to the stack.
func (u *userStack) write(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	proto := ipv4.ProtocolNumber
	switch p[0] >> 4 {
	case 4:
	case 6:
		proto = ipv6.ProtocolNumber
	default:
		return nil // not IP: drop
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	u.ep.InjectInbound(proto, pkb)
	pkb.DecRef()
	return nil
}

func (u *userStack) close() {
	u.cancel() // wakes read
	u.stack.Close()
	u.ep.Close()
}

// destAllowed decides which resolved addresses the tunnel carries traffic
// to: public internet only; a variable so tests can use a stack-internal peer.
var destAllowed = Allowed

// resolveDest is the address host (a name or an IPv4 literal) stands for
// through the tunnel; names are resolved by the relay's DNS servers.
func (u *userStack) resolveDest(ctx context.Context, host string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		// Fully qualified: not also tried under the host's search domains.
		ips, err := u.resolver.LookupNetIP(ctx, "ip4", strings.TrimSuffix(host, ".")+".")
		if err != nil {
			return netip.Addr{}, err
		}
		if len(ips) == 0 {
			return netip.Addr{}, fmt.Errorf("%s: no IPv4 address", host)
		}
		ip = ips[0]
	}
	if !ip.Is4() {
		return netip.Addr{}, errors.New("only IPv4 destinations go through the tunnel")
	}
	if !destAllowed(ip) {
		// After resolution: a public name can point into the relay's own
		// network.
		return netip.Addr{}, fmt.Errorf("%s (%s): %w", host, ip, ErrNotAllowed)
	}
	return ip, nil
}

// dial connects to host:port through the tunnel; host is a name or an
// IPv4 literal.
func (u *userStack) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	ip, err := u.resolveDest(ctx, host)
	if err != nil {
		return nil, err
	}
	fa := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: uint16(port)}
	c, err := gonet.DialContextTCP(ctx, u.stack, fa, ipv4.ProtocolNumber)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", net.JoinHostPort(ip.String(), strconv.Itoa(port)), err)
	}
	return c, nil
}

// listenUDP is an unconnected UDP socket on the stack's address: WriteTo
// sends into the tunnel to any *net.UDPAddr, ReadFrom takes what comes back.
// The caller checks the destinations (resolveDest).
func (u *userStack) listenUDP() (net.PacketConn, error) {
	fa := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(u.addr.AsSlice())}
	return gonet.DialUDP(u.stack, &fa, nil, ipv4.ProtocolNumber)
}

// gstackMu serializes newGStack's change of GOMAXPROCS.
var gstackMu sync.Mutex

// newGStack is stack.New with one TCP processor: gVisor starts GOMAXPROCS of
// them for every stack and offers no option, and an exit's stack carries few
// connections. GOMAXPROCS is lowered only while the stack is made.
func newGStack(opts stack.Options) *stack.Stack {
	gstackMu.Lock()
	defer gstackMu.Unlock()
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	return stack.New(opts)
}
