// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// socksServer is the smallest SOCKS5 entry: CONNECT and UDP ASSOCIATE with no
// authentication. A connection to it is its own far side: it echoes what it is
// sent (a connection to port 53 is answered as a DNS server), so nothing
// leaves the loopback and what was asked of it can be read afterwards.
type socksServer struct {
	t        *testing.T
	listener net.Listener

	mu        sync.Mutex
	connects  []target // CONNECT requests, in order
	datagrams []target // destinations of UDP datagrams, in order
	// rep to answer CONNECT to host:port with, instead of success.
	connectRep map[string]byte
	// rep to answer UDP ASSOCIATE with, instead of success.
	associateRep byte
	// Closes the control connection of every association once it has relayed
	// that many datagrams (0: never).
	dropAfter int
	// Refuses every later association once dropAfter closed one.
	refuseAfterDrop bool
	// Names the DNS server answers with.
	names map[string]net.IP
	// Every control connection, to close them all.
	controls []net.Conn
	// Receives once for each association whose control connection ended.
	released chan struct{}
}

type target struct {
	atyp byte
	host string
	port int
}

func newSocksServer(t *testing.T) *socksServer {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &socksServer{t: t, listener: l, connectRep: map[string]byte{}, names: map[string]net.IP{}, released: make(chan struct{}, 8)}
	t.Cleanup(func() {
		_ = l.Close()
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.controls {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.controls = append(s.controls, c)
			s.mu.Unlock()
			go s.serve(c)
		}
	}()
	return s
}

func (s *socksServer) addr() string { return s.listener.Addr().String() }

func (s *socksServer) entry() *entry { return &entry{addr: s.addr()} }

func (s *socksServer) asked() []target {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]target(nil), s.connects...)
}

func (s *socksServer) sent() []target {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]target(nil), s.datagrams...)
}

func (s *socksServer) serve(c net.Conn) {
	defer c.Close()
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil {
		return
	}
	if _, err := io.ReadFull(c, make([]byte, head[1])); err != nil {
		return
	}
	_, _ = c.Write([]byte{5, 0})
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case atypIPv4:
		b := make([]byte, 4)
		_, _ = io.ReadFull(c, b)
		host = net.IP(b).String()
	case atypIPv6:
		b := make([]byte, 16)
		_, _ = io.ReadFull(c, b)
		host = net.IP(b).String()
	case atypDomain:
		l := make([]byte, 1)
		_, _ = io.ReadFull(c, l)
		b := make([]byte, l[0])
		_, _ = io.ReadFull(c, b)
		host = string(b)
	}
	pb := make([]byte, 2)
	_, _ = io.ReadFull(c, pb)
	port := int(binary.BigEndian.Uint16(pb))
	switch req[1] {
	case cmdConnect:
		s.mu.Lock()
		s.connects = append(s.connects, target{req[3], host, port})
		rep := s.connectRep[net.JoinHostPort(host, strconv.Itoa(port))]
		s.mu.Unlock()
		if rep != 0 {
			_, _ = c.Write([]byte{5, rep, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		if port == 53 {
			s.dns(c)
			return
		}
		_, _ = io.Copy(c, c)
	case cmdUDPAssociate:
		s.mu.Lock()
		rep := s.associateRep
		s.mu.Unlock()
		if rep != 0 {
			_, _ = c.Write([]byte{5, rep, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		s.relay(c)
	default:
		_, _ = c.Write([]byte{5, repCommandUnsupported, 0, 1, 0, 0, 0, 0, 0, 0})
	}
}

// relay echoes every datagram back to its sender, from the address it was
// sent to, until the control connection ends.
func (s *socksServer) relay(control net.Conn) {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		s.t.Error(err)
		return
	}
	defer u.Close()
	port := u.LocalAddr().(*net.UDPAddr).Port
	_, _ = control.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)})
	go func() {
		_, _ = io.Copy(io.Discard, control)
		s.released <- struct{}{}
		_ = u.Close()
	}()
	buf := make([]byte, 65535)
	relayed := 0
	for {
		n, from, err := u.ReadFromUDP(buf)
		if err != nil {
			return
		}
		data, to, ok := parseUDPDatagram(buf[:n])
		if !ok {
			continue
		}
		host, port, _ := udpTarget(to)
		atyp := byte(atypDomain)
		if net.ParseIP(host) != nil {
			atyp = atypIPv4
			if net.ParseIP(host).To4() == nil {
				atyp = atypIPv6
			}
		}
		s.mu.Lock()
		s.datagrams = append(s.datagrams, target{atyp, host, port})
		drop := s.dropAfter
		s.mu.Unlock()
		// The answer carries the header of the datagram it answers.
		_, _ = u.WriteToUDP(append(append([]byte(nil), buf[:n-len(data)]...), data...), from)
		relayed++
		if drop > 0 && relayed >= drop {
			s.mu.Lock()
			if s.refuseAfterDrop {
				s.associateRep = repFailure
			}
			s.mu.Unlock()
			_ = control.Close()
			return
		}
	}
}

// dns answers A queries from s.names over the DNS-over-TCP framing, AAAA with
// no records.
func (s *socksServer) dns(c net.Conn) {
	for {
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, query); err != nil {
			return
		}
		var m dnsmessage.Message
		if err := m.Unpack(query); err != nil || len(m.Questions) != 1 {
			return
		}
		q := m.Questions[0]
		answer := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true}, Questions: m.Questions}
		s.mu.Lock()
		ip, known := s.names[q.Name.String()]
		s.mu.Unlock()
		switch {
		case !known:
			answer.RCode = dnsmessage.RCodeNameError
		case q.Type == dnsmessage.TypeA && ip.To4() != nil:
			var a [4]byte
			copy(a[:], ip.To4())
			answer.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: a},
			}}
		}
		packed, err := answer.Pack()
		if err != nil {
			return
		}
		_, _ = c.Write(binary.BigEndian.AppendUint16(nil, uint16(len(packed))))
		_, _ = c.Write(packed)
	}
}

func testContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestEntryConnectEchoesAndSendsNamesAsDomains(t *testing.T) {
	s := newSocksServer(t)
	e := s.entry()
	for _, c := range []struct {
		address string
		want    target
	}{
		{"203.0.113.9:443", target{atypIPv4, "203.0.113.9", 443}},
		{"[2606:4700::1111]:853", target{atypIPv6, "2606:4700::1111", 853}},
		{"vpn.example.test:1194", target{atypDomain, "vpn.example.test", 1194}},
	} {
		conn, err := e.DialContext(testContext(t), "tcp", c.address)
		if err != nil {
			t.Fatalf("%s: %v", c.address, err)
		}
		if _, err := conn.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
			t.Fatalf("%s: echo %q, %v", c.address, got, err)
		}
		conn.Close()
		asked := s.asked()
		if last := asked[len(asked)-1]; last != c.want {
			t.Fatalf("%s: the entry was asked for %+v, want %+v", c.address, last, c.want)
		}
	}
}

func TestEntryUDPAssociationEchoesIPAndDomainDatagrams(t *testing.T) {
	s := newSocksServer(t)
	pc, err := s.entry().ListenPacket(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 100)

	if _, err := pc.WriteTo([]byte("one"), &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 443}); err != nil {
		t.Fatal(err)
	}
	n, from, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "one" {
		t.Fatalf("IPv4 echo %q, %v", buf[:n], err)
	}
	if u, ok := from.(*net.UDPAddr); !ok || u.Port != 443 || !u.IP.Equal(net.IPv4(203, 0, 113, 9)) {
		t.Fatalf("sender %v", from)
	}

	if _, err := pc.WriteTo([]byte("two"), domainAddr{Host: "quic.example.test", Port: 443}); err != nil {
		t.Fatal(err)
	}
	n, from, err = pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "two" {
		t.Fatalf("domain echo %q, %v", buf[:n], err)
	}
	if d, ok := from.(domainAddr); !ok || d.Host != "quic.example.test" {
		t.Fatalf("sender %v", from)
	}
	sent := s.sent()
	if len(sent) != 2 || sent[1] != (target{atypDomain, "quic.example.test", 443}) {
		t.Fatalf("the entry received %+v", sent)
	}
}

func TestEntryDialUDPIsConnected(t *testing.T) {
	s := newSocksServer(t)
	conn, err := s.entry().DialUDP(testContext(t), "vpn.example.test:1194")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 100)
	n, err := conn.Read(got)
	if err != nil || !bytes.Equal(got[:n], []byte("hello")) {
		t.Fatalf("read %q, %v", got[:n], err)
	}
	if conn.RemoteAddr().String() != "vpn.example.test:1194" {
		t.Fatalf("remote %v", conn.RemoteAddr())
	}
}

func TestEntryAssociationDiesWithItsControlConnection(t *testing.T) {
	s := newSocksServer(t)
	s.dropAfter = 1
	pc, err := s.entry().ListenPacket(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = pc.WriteTo([]byte("x"), &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 1})
	buf := make([]byte, 10)
	// The echo may or may not beat the drop; the read after it must fail.
	var err2 error
	for i := 0; i < 2 && err2 == nil; i++ {
		_, _, err2 = pc.ReadFrom(buf)
	}
	if !errors.Is(err2, net.ErrClosed) {
		t.Fatalf("read after the entry dropped the association: %v", err2)
	}
}

func TestEntryClosingTheSocketClosesTheControlConnection(t *testing.T) {
	s := newSocksServer(t)
	pc, err := s.entry().ListenPacket(testContext(t))
	if err != nil {
		t.Fatal(err)
	}
	_ = pc.Close()
	select {
	case <-s.released:
	case <-time.After(5 * time.Second):
		t.Fatal("the control connection stayed open after Close")
	}
}

func TestEntryLookupResolvesThroughTheEntryOnly(t *testing.T) {
	s := newSocksServer(t)
	s.names["vpn.example.test."] = net.ParseIP("203.0.113.77")
	ips, err := s.entry().LookupIP(testContext(t), "vpn.example.test")
	if err != nil || len(ips) != 1 || !ips[0].Equal(net.ParseIP("203.0.113.77")) {
		t.Fatalf("lookup: %v, %v", ips, err)
	}
	asked := s.asked()
	if len(asked) != 1 || asked[0] != (target{atypIPv4, "1.1.1.1", 53}) {
		t.Fatalf("DNS was asked through %+v", asked)
	}
	if ips, err := s.entry().LookupIP(testContext(t), "198.51.100.5"); err != nil || len(ips) != 1 {
		t.Fatalf("a literal needs no lookup: %v, %v", ips, err)
	}
	if _, err := s.entry().LookupIP(testContext(t), "nothing.example.test"); err == nil {
		t.Fatal("an unknown name resolved")
	}
}

func TestEntryLookupFallsBackToTheSecondServer(t *testing.T) {
	s := newSocksServer(t)
	s.connectRep["1.1.1.1:53"] = repHostUnreachable
	s.names["vpn.example.test."] = net.ParseIP("203.0.113.77")
	ips, err := s.entry().LookupIP(testContext(t), "vpn.example.test")
	if err != nil || len(ips) != 1 {
		t.Fatalf("lookup: %v, %v", ips, err)
	}
	asked := s.asked()
	if len(asked) != 2 || asked[1] != (target{atypIPv4, "1.0.0.1", 53}) {
		t.Fatalf("DNS was asked through %+v", asked)
	}
}

func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

func TestEntryFaultsAreToldFromFarFaults(t *testing.T) {
	gone := &entry{addr: closedPort(t)}
	if _, err := gone.DialContext(testContext(t), "tcp", "203.0.113.9:443"); !errors.As(err, new(entryFault)) {
		t.Fatalf("connection refused by the entry: %v", err)
	}
	if _, err := gone.ListenPacket(testContext(t)); !errors.As(err, new(entryFault)) {
		t.Fatalf("association with an entry that is gone: %v", err)
	}
	if err := viaFailure(gone, nil); err == nil || err.(failure).reason != reasonEntry {
		t.Fatalf("viaFailure: %v", err)
	}

	s := newSocksServer(t)
	e := s.entry()
	s.connectRep["203.0.113.9:443"] = repHostUnreachable
	s.connectRep["203.0.113.9:444"] = repCommandUnsupported
	_, err := e.DialContext(testContext(t), "tcp", "203.0.113.9:443")
	if !errors.As(err, new(farFault)) || errors.As(err, new(entryFault)) {
		t.Fatalf("host unreachable behind the entry: %v", err)
	}
	if e.faulted() != nil {
		t.Fatal("the far side not answering is not a fault of the entry")
	}
	if _, err := e.DialContext(testContext(t), "tcp", "203.0.113.9:444"); !errors.As(err, new(entryFault)) {
		t.Fatalf("CONNECT refused by the entry: %v", err)
	}
	s.associateRep = repFailure
	if _, err := e.ListenPacket(testContext(t)); !errors.As(err, new(entryFault)) {
		t.Fatalf("UDP ASSOCIATE refused: %v", err)
	}
	// A request the entry carries out afterwards clears the fault.
	s.associateRep = 0
	conn, err := e.DialContext(testContext(t), "tcp", "203.0.113.9:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if e.faulted() != nil {
		t.Fatalf("fault outlived a good request: %v", e.faulted())
	}
}

func TestParseEntryTakesLoopbackOnly(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:1080", "[::1]:1080", "127.5.5.5:9"} {
		if _, err := parseEntry(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"10.0.0.1:1080", "0.0.0.0:1080", "192.168.1.2:1", "8.8.8.8:1080", "localhost:1080", "example.com:1080", "127.0.0.1", "127.0.0.1:0", "127.0.0.1:99999", ""} {
		if _, err := parseEntry(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestOpenRefusesAnEntryThatIsNotLoopback(t *testing.T) {
	a := open(request{ID: 7, ViaSocks: "10.0.0.1:1080", OpenVPN: &openvpnConfig{Config: "remote vpn.example.test 1194 udp\n"}})
	if a.Error == "" || a.Reason != "" || a.Port != 0 {
		t.Fatalf("answer %+v: want an error without a reason", a)
	}
	a = open(request{ID: 8, ViaSocks: "8.8.8.8:1080", Psiphon: &psiphonConfig{ServerEntry: "x"}, Probe: "example.com:443"})
	if a.Error == "" || a.Reason != "" {
		t.Fatalf("answer %+v: want an error without a reason", a)
	}
}
