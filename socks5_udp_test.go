// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// stackExit is an exit that is a userspace stack, the way an OpenVPN exit is.
type stackExit struct{ s *userStack }

func (e stackExit) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	return e.s.dial(ctx, host, port)
}
func (e stackExit) close()                             {}
func (e stackExit) listenUDP() (net.PacketConn, error) { return e.s.listenUDP() }
func (e stackExit) resolveDest(ctx context.Context, host string) (netip.Addr, error) {
	return e.s.resolveDest(ctx, host)
}

const (
	peerEchoPort = 7000
	peerName     = "peer.example.test."
)

var (
	exitAddr = netip.MustParseAddr("8.8.8.8")
	peerAddr = netip.MustParseAddr("8.8.4.4")
)

// wiredStacks returns a stack for an exit and one for a peer reachable
// through it (a UDP echo on 7000, a DNS server on 53 that knows one name),
// joined by a pump of packets in memory.
func wiredStacks(t *testing.T) (exit, peer *userStack) {
	t.Helper()
	var err error
	if exit, err = newUserStack(exitAddr, []netip.Addr{peerAddr}, 1500); err != nil {
		t.Fatal(err)
	}
	if peer, err = newUserStack(peerAddr, []netip.Addr{peerAddr}, 1500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { exit.close(); peer.close() })
	pump := func(from, to *userStack) {
		buf := make([]byte, 2000)
		for {
			n, err := from.read(buf)
			if err != nil {
				return
			}
			_ = to.write(buf[:n])
		}
	}
	go pump(exit, peer)
	go pump(peer, exit)

	serve := func(port uint16, answer func([]byte) []byte) {
		fa := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(peerAddr.AsSlice()), Port: port}
		c, err := gonet.DialUDP(peer.stack, &fa, nil, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		go func() {
			buf := make([]byte, 2000)
			for {
				n, from, err := c.ReadFrom(buf)
				if err != nil {
					return
				}
				if reply := answer(buf[:n]); reply != nil {
					_, _ = c.WriteTo(reply, from)
				}
			}
		}()
	}
	serve(peerEchoPort, func(b []byte) []byte { return append([]byte(nil), b...) })
	serve(53, func(query []byte) []byte {
		var m dnsmessage.Message
		if m.Unpack(query) != nil || len(m.Questions) != 1 {
			return nil
		}
		q := m.Questions[0]
		answer := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true}, Questions: m.Questions}
		if q.Name.String() == peerName && q.Type == dnsmessage.TypeA {
			var a [4]byte
			copy(a[:], peerAddr.AsSlice())
			answer.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: a},
			}}
		} else {
			answer.RCode = dnsmessage.RCodeNameError
		}
		packed, err := answer.Pack()
		if err != nil {
			return nil
		}
		return packed
	})
	return exit, peer
}

func TestUDPAssociateRelaysThroughAStackExit(t *testing.T) {
	exit, _ := wiredStacks(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go serveSocks(l, stackExit{exit})

	pc, err := (&entry{addr: l.Addr().String()}).ListenPacket(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	buf := make([]byte, 100)
	roundTrip := func(to net.Addr, payload string) (string, net.Addr, error) {
		if _, err := pc.WriteTo([]byte(payload), to); err != nil {
			t.Fatal(err)
		}
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, from, err := pc.ReadFrom(buf)
		return string(buf[:n]), from, err
	}

	got, from, err := roundTrip(&net.UDPAddr{IP: net.IP(peerAddr.AsSlice()), Port: peerEchoPort}, "by address")
	if err != nil || got != "by address" {
		t.Fatalf("IPv4 datagram: %q, %v", got, err)
	}
	if u, ok := from.(*net.UDPAddr); !ok || u.Port != peerEchoPort || !u.IP.Equal(net.IP(peerAddr.AsSlice())) {
		t.Fatalf("reply came from %v", from)
	}

	// The name is resolved by the exit's DNS server, on the far side.
	got, _, err = roundTrip(domainAddr{Host: "peer.example.test", Port: peerEchoPort}, "by name")
	if err != nil || got != "by name" {
		t.Fatalf("domain datagram: %q, %v", got, err)
	}

	// Datagrams to private addresses and local names are dropped, not relayed.
	for _, to := range []net.Addr{
		&net.UDPAddr{IP: net.IPv4(10, 1, 2, 3), Port: peerEchoPort},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: peerEchoPort},
		domainAddr{Host: "localhost", Port: peerEchoPort},
	} {
		if _, err := pc.WriteTo([]byte("private"), to); err != nil {
			t.Fatal(err)
		}
	}
	_ = pc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, from, err := pc.ReadFrom(buf); err == nil {
		t.Fatalf("a datagram to a private destination came back from %v: %q", from, buf[:n])
	}
	// And the association still works after them.
	if got, _, err := roundTrip(&net.UDPAddr{IP: net.IP(peerAddr.AsSlice()), Port: peerEchoPort}, "again"); err != nil || got != "again" {
		t.Fatalf("after the refused ones: %q, %v", got, err)
	}
}

func TestUDPAssociateServesOneClientAddress(t *testing.T) {
	exit, _ := wiredStacks(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go serveSocks(l, stackExit{exit})
	pc, err := (&entry{addr: l.Addr().String()}).ListenPacket(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	// The first sender is the client.
	_, _ = pc.WriteTo([]byte("first"), &net.UDPAddr{IP: net.IP(peerAddr.AsSlice()), Port: peerEchoPort})
	_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, _, err := pc.ReadFrom(make([]byte, 10)); err != nil {
		t.Fatal(err)
	}
	// Another socket sending to the same relay port gets nothing.
	other, err := net.DialUDP("udp", nil, pc.(*entryPacketConn).udp.RemoteAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	atyp, address, _ := socksAddress(peerAddr.String())
	datagram := append([]byte{0, 0, 0, atyp}, address...)
	datagram = append(datagram, byte(peerEchoPort>>8), byte(peerEchoPort&0xff))
	datagram = append(datagram, "intruder"...)
	_, _ = other.Write(datagram)
	_ = other.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, err := other.Read(make([]byte, 100)); err == nil {
		t.Fatalf("a second client address was served (%d bytes)", n)
	}
}
