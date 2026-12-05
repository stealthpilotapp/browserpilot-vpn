// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

// A SOCKS5 client to the entry of an exit: a local SOCKS5 listener (of another
// helper of the host app, or of an OpenVPN exit of this process) through which
// an OpenVPN or Psiphon exit reaches its own server. With an entry set,
// nothing of the exit leaves this process except to the entry's loopback
// address: TCP is CONNECT, UDP is one UDP ASSOCIATE per socket, and names are
// sent to the entry as domains or resolved there (LookupIP).

package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// reasonEntry: the entry itself could not be reached or refused the command,
// as against its far side not answering (reasonUnreachable).
const reasonEntry = "entry_unreachable"

// How long the entry may take to answer a SOCKS5 handshake, and a DNS server
// behind it to answer a lookup.
const (
	entryHandshakeTimeout = 15 * time.Second
	entryLookupTimeout    = 10 * time.Second
)

// The DNS servers a lookup asks, in this order, over TCP through the entry.
var entryDNSServers = []string{"1.1.1.1:53", "1.0.0.1:53"}

// entryFault is a failure of the entry itself: it did not accept the
// connection, spoke something else than SOCKS5, or refused the command.
type entryFault struct{ err error }

func (f entryFault) Error() string { return "entry: " + f.err.Error() }
func (f entryFault) Unwrap() error { return f.err }

// farFault is the entry answering that its far side could not be reached.
type farFault struct{ rep byte }

func (f farFault) Error() string {
	return fmt.Sprintf("the entry could not reach the host (reply %d)", f.rep)
}

// entry is a SOCKS5 server on the loopback to reach everything through.
type entry struct {
	addr  string
	mu    sync.Mutex
	fault error
}

// parseEntry accepts only "ip:port" on the loopback: an entry is always a
// local listener, and anything else would let an exit's traffic leave the
// machine in a way this process does not control.
func parseEntry(viaSocks string) (*entry, error) {
	host, portText, err := net.SplitHostPort(viaSocks)
	if err != nil {
		return nil, fmt.Errorf("viaSocks: %w", err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.IsLoopback() {
		return nil, errors.New("viaSocks must be a loopback address")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("viaSocks has no valid port")
	}
	return &entry{addr: net.JoinHostPort(ip.String(), portText)}, nil
}

// faulted is the last failure of the entry itself that no later request
// outlived, or nil. The exits read it to name why they could not start: the
// libraries under them wrap dial errors in their own.
func (e *entry) faulted() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.fault
}

func (e *entry) note(err error) {
	var f entryFault
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case err == nil:
		e.fault = nil
	case errors.As(err, &f):
		e.fault = err
	}
}

// entryReply says whether a reply to CONNECT is the entry's own failure; the
// others say its far side did not answer (not allowed, network, host
// unreachable, refused, TTL expired).
func entryReply(rep byte) bool {
	switch rep {
	case 2, 3, 4, 5, 6:
		return false
	}
	return true
}

// control connects to the entry and does the greeting; the caller sends its
// command on it. ctx ends the handshake and, through the returned stop, is
// forgotten once it is over.
func (e *entry) control(ctx context.Context) (net.Conn, func(), error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.addr)
	if err != nil {
		return nil, nil, entryFault{err}
	}
	deadline := time.Now().Add(entryHandshakeTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	if _, err := conn.Write([]byte{socksVersion, 1, 0}); err != nil {
		stop()
		_ = conn.Close()
		return nil, nil, entryFault{err}
	}
	answer := make([]byte, 2)
	if _, err := io.ReadFull(conn, answer); err != nil || answer[0] != socksVersion || answer[1] != 0 {
		stop()
		_ = conn.Close()
		if err == nil {
			err = fmt.Errorf("greeting answered %v", answer)
		}
		return nil, nil, entryFault{err}
	}
	return conn, func() {
		stop()
		_ = conn.SetDeadline(time.Time{})
	}, nil
}

// command sends a request and reads the reply: its code and the bound port.
func command(conn net.Conn, cmd byte, host string, port int) (rep byte, bound int, err error) {
	msg, err := socksRequest(cmd, host, port)
	if err != nil {
		return 0, 0, err
	}
	if _, err := conn.Write(msg); err != nil {
		return 0, 0, entryFault{err}
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return 0, 0, entryFault{err}
	}
	if head[0] != socksVersion {
		return 0, 0, entryFault{fmt.Errorf("reply of version %d", head[0])}
	}
	var size int
	switch head[3] {
	case atypIPv4:
		size = 4
	case atypIPv6:
		size = 16
	case atypDomain:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return 0, 0, entryFault{err}
		}
		size = int(length[0])
	default:
		return 0, 0, entryFault{fmt.Errorf("reply with address type %d", head[3])}
	}
	tail := make([]byte, size+2)
	if _, err := io.ReadFull(conn, tail); err != nil {
		return 0, 0, entryFault{err}
	}
	return head[1], int(binary.BigEndian.Uint16(tail[size:])), nil
}

func socksRequest(cmd byte, host string, port int) ([]byte, error) {
	msg := []byte{socksVersion, cmd, 0}
	atyp, address, err := socksAddress(host)
	if err != nil {
		return nil, err
	}
	msg = append(msg, atyp)
	msg = append(msg, address...)
	return binary.BigEndian.AppendUint16(msg, uint16(port)), nil
}

// socksAddress encodes a host: an IP literal as such, a name as a domain, so
// that the entry resolves it on its far side.
func socksAddress(host string) (byte, []byte, error) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			a := ip.As4()
			return atypIPv4, a[:], nil
		}
		a := ip.As16()
		return atypIPv6, a[:], nil
	}
	if host == "" || len(host) > 255 {
		return 0, nil, fmt.Errorf("bad host name %q", host)
	}
	return atypDomain, append([]byte{byte(len(host))}, host...), nil
}

func splitTarget(address string) (string, int, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 0 || port > 65535 {
		return "", 0, fmt.Errorf("bad port in %q", address)
	}
	return host, port, nil
}

// DialContext opens a TCP connection to address (host:port, the host an IP
// or a name) through the entry.
func (e *entry) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("entry: %s is not TCP", network)
	}
	host, port, err := splitTarget(address)
	if err != nil {
		return nil, err
	}
	conn, done, err := e.control(ctx)
	if err != nil {
		e.note(err)
		return nil, err
	}
	rep, _, err := command(conn, cmdConnect, host, port)
	if err == nil && rep != repSuccess {
		err = farFault{rep}
		if entryReply(rep) {
			err = entryFault{fmt.Errorf("CONNECT refused (reply %d)", rep)}
		}
	}
	if err != nil {
		done()
		_ = conn.Close()
		e.note(err)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	done()
	e.note(nil)
	remote := net.Addr(&net.TCPAddr{})
	if ip, err := netip.ParseAddr(host); err == nil {
		remote = &net.TCPAddr{IP: ip.AsSlice(), Port: port}
	}
	return &entryConn{Conn: conn, remote: remote}, nil
}

// entryConn reports the destination as its remote address, not the entry's.
type entryConn struct {
	net.Conn
	remote net.Addr
}

func (c *entryConn) RemoteAddr() net.Addr { return c.remote }

// domainAddr is the address of a UDP peer given by name: the entry resolves it.
type domainAddr struct {
	Host string
	Port int
}

func (a domainAddr) Network() string { return "udp" }
func (a domainAddr) String() string  { return net.JoinHostPort(a.Host, strconv.Itoa(a.Port)) }

// udpHeaderRoom is the most a SOCKS5 UDP header takes (a 255 byte domain).
const udpHeaderRoom = 4 + 1 + 255 + 2

// entryPacketConn is one UDP association with the entry: datagrams go to its
// relay port on the loopback and the association lasts as long as the TCP
// connection that asked for it.
type entryPacketConn struct {
	control   net.Conn
	udp       *net.UDPConn
	closeOnce sync.Once
	readLock  sync.Mutex
	readBuf   []byte
	// Closed when the entry ended the association by dropping the control
	// connection (not when Close did).
	entryEnded chan struct{}
	closed     chan struct{}
}

// ListenPacket opens a UDP association with the entry. WriteTo takes a
// *net.UDPAddr or a domainAddr; ReadFrom returns the sender the same way.
func (e *entry) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	conn, done, err := e.control(ctx)
	if err != nil {
		e.note(err)
		return nil, err
	}
	rep, port, err := command(conn, cmdUDPAssociate, "0.0.0.0", 0)
	if err == nil && rep != repSuccess {
		err = entryFault{fmt.Errorf("UDP ASSOCIATE refused (reply %d)", rep)}
	}
	if err != nil {
		done()
		_ = conn.Close()
		e.note(err)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	// The relay is always on the entry's own address, whatever the reply names.
	host, _, _ := net.SplitHostPort(e.addr)
	relay, err := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		done()
		_ = conn.Close()
		return nil, entryFault{err}
	}
	udp, err := net.DialUDP("udp", nil, relay)
	if err != nil {
		done()
		_ = conn.Close()
		err = entryFault{err}
		e.note(err)
		return nil, err
	}
	done()
	e.note(nil)
	pc := &entryPacketConn{control: conn, udp: udp, readBuf: make([]byte, 65535+udpHeaderRoom), entryEnded: make(chan struct{}), closed: make(chan struct{})}
	go func() {
		_, _ = io.Copy(io.Discard, conn)
		select {
		case <-pc.closed:
		default:
			close(pc.entryEnded)
		}
		_ = pc.Close()
	}()
	return pc, nil
}

// udpTarget is the address a datagram is sent to.
func udpTarget(a net.Addr) (string, int, error) {
	switch a := a.(type) {
	case *net.UDPAddr:
		if a == nil || a.IP == nil {
			return "", 0, errors.New("no destination address")
		}
		return a.IP.String(), a.Port, nil
	case domainAddr:
		return a.Host, a.Port, nil
	case *domainAddr:
		return a.Host, a.Port, nil
	case nil:
		return "", 0, errors.New("no destination address")
	}
	return splitTarget(a.String())
}

func (c *entryPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	host, port, err := udpTarget(addr)
	if err != nil {
		return 0, err
	}
	atyp, address, err := socksAddress(host)
	if err != nil {
		return 0, err
	}
	msg := make([]byte, 0, 4+len(address)+2+len(p))
	msg = append(msg, 0, 0, 0, atyp)
	msg = append(msg, address...)
	msg = binary.BigEndian.AppendUint16(msg, uint16(port))
	msg = append(msg, p...)
	if _, err := c.udp.Write(msg); err != nil {
		return 0, c.ended(err)
	}
	return len(p), nil
}

func (c *entryPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readLock.Lock()
	defer c.readLock.Unlock()
	for {
		n, err := c.udp.Read(c.readBuf)
		if err != nil {
			return 0, nil, c.ended(err)
		}
		data, from, ok := parseUDPDatagram(c.readBuf[:n])
		if !ok {
			continue
		}
		return copy(p, data), from, nil
	}
}

// ended names a socket error after the entry dropped the association.
func (c *entryPacketConn) ended(err error) error {
	select {
	case <-c.entryEnded:
		return fmt.Errorf("the entry ended the UDP association: %w", net.ErrClosed)
	default:
		return err
	}
}

// parseUDPDatagram strips the SOCKS5 header; ok is false for a datagram that
// is malformed or fragmented (fragments are not reassembled, RFC 1928 allows
// dropping them).
func parseUDPDatagram(b []byte) (data []byte, from net.Addr, ok bool) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return nil, nil, false
	}
	off := 4
	var ip net.IP
	var host string
	switch b[3] {
	case atypIPv4:
		if len(b) < off+4+2 {
			return nil, nil, false
		}
		ip = net.IP(append([]byte(nil), b[off:off+4]...))
		off += 4
	case atypIPv6:
		if len(b) < off+16+2 {
			return nil, nil, false
		}
		ip = net.IP(append([]byte(nil), b[off:off+16]...))
		off += 16
	case atypDomain:
		if len(b) < off+1 || len(b) < off+1+int(b[off])+2 {
			return nil, nil, false
		}
		host = string(b[off+1 : off+1+int(b[off])])
		off += 1 + int(b[off])
	default:
		return nil, nil, false
	}
	port := int(binary.BigEndian.Uint16(b[off:]))
	off += 2
	if ip != nil {
		return b[off:], &net.UDPAddr{IP: ip, Port: port}, true
	}
	return b[off:], domainAddr{Host: host, Port: port}, true
}

func (c *entryPacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closed)
		err = c.udp.Close()
		_ = c.control.Close()
	})
	return err
}

func (c *entryPacketConn) LocalAddr() net.Addr                { return c.udp.LocalAddr() }
func (c *entryPacketConn) SetDeadline(t time.Time) error      { return c.udp.SetDeadline(t) }
func (c *entryPacketConn) SetReadDeadline(t time.Time) error  { return c.udp.SetReadDeadline(t) }
func (c *entryPacketConn) SetWriteDeadline(t time.Time) error { return c.udp.SetWriteDeadline(t) }

// DialUDP is a connected datagram socket to address (host:port) over its own
// association: Write sends to it, Read takes what arrives.
func (e *entry) DialUDP(ctx context.Context, address string) (net.Conn, error) {
	host, port, err := splitTarget(address)
	if err != nil {
		return nil, err
	}
	pc, err := e.ListenPacket(ctx)
	if err != nil {
		return nil, err
	}
	var remote net.Addr = domainAddr{Host: host, Port: port}
	if ip, err := netip.ParseAddr(host); err == nil {
		remote = &net.UDPAddr{IP: ip.AsSlice(), Port: port}
	}
	return &entryUDPConn{PacketConn: pc, remote: remote}, nil
}

type entryUDPConn struct {
	net.PacketConn
	remote net.Addr
}

func (c *entryUDPConn) Read(p []byte) (int, error) {
	n, _, err := c.ReadFrom(p)
	return n, err
}

func (c *entryUDPConn) Write(p []byte) (int, error) { return c.WriteTo(p, c.remote) }
func (c *entryUDPConn) RemoteAddr() net.Addr        { return c.remote }

// LookupIP resolves host through the entry: DNS over TCP to 1.1.1.1, then
// 1.0.0.1, each reached by CONNECT. An IP literal is returned as it is.
func (e *entry) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return []net.IP{ip.AsSlice()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, entryLookupTimeout)
	defer cancel()
	name, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, fmt.Errorf("lookup %s: %w", host, err)
	}
	var last error
	for _, server := range entryDNSServers {
		ips, err := e.lookupAt(ctx, server, name)
		if err == nil {
			return ips, nil
		}
		last = err
		var f entryFault
		if errors.As(err, &f) || ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("lookup %s: %w", host, last)
}

// lookupAt asks one DNS server for the A and then the AAAA records of name on
// one connection.
func (e *entry) lookupAt(ctx context.Context, server string, name dnsmessage.Name) ([]net.IP, error) {
	conn, err := e.DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	var ips []net.IP
	var failure error
	for _, kind := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		got, err := dnsQuery(conn, name, kind)
		if err != nil {
			failure = err
			continue
		}
		ips = append(ips, got...)
	}
	if len(ips) == 0 {
		if failure == nil {
			failure = errors.New("no such host")
		}
		return nil, failure
	}
	return ips, nil
}

func dnsQuery(conn net.Conn, name dnsmessage.Name, kind dnsmessage.Type) ([]net.IP, error) {
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, err
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	query, err := (&dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: kind, Class: dnsmessage.ClassINET}},
	}).Pack()
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(binary.BigEndian.AppendUint16(nil, uint16(len(query)))); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, err
	}
	answer := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(conn, answer); err != nil {
		return nil, err
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(answer)
	if err != nil {
		return nil, err
	}
	if header.ID != id {
		return nil, errors.New("DNS answer for another query")
	}
	if header.RCode != dnsmessage.RCodeSuccess {
		return nil, fmt.Errorf("DNS answered %v", header.RCode)
	}
	if err := parser.SkipAllQuestions(); err != nil {
		return nil, err
	}
	var ips []net.IP
	for {
		h, err := parser.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return ips, nil
		}
		if err != nil {
			return nil, err
		}
		switch h.Type {
		case dnsmessage.TypeA:
			r, err := parser.AResource()
			if err != nil {
				return nil, err
			}
			ips = append(ips, net.IP(r.A[:]))
		case dnsmessage.TypeAAAA:
			r, err := parser.AAAAResource()
			if err != nil {
				return nil, err
			}
			ips = append(ips, net.IP(r.AAAA[:]))
		default:
			if err := parser.SkipAnswer(); err != nil {
				return nil, err
			}
		}
	}
}

// dialTransport is the dialer of an OpenVPN exit: its server over TCP or UDP.
func (e *entry) dialTransport(ctx context.Context, network, address string) (net.Conn, error) {
	if strings.HasPrefix(network, "udp") {
		return e.DialUDP(ctx, address)
	}
	return e.DialContext(ctx, network, address)
}

// watch calls stop once the entry shows a fault, so that an exit waiting for
// its server does not wait out its timeout for an entry that is gone.
func (e *entry) watch(ctx context.Context, stop func()) {
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if e.faulted() != nil {
				stop()
				return
			}
		}
	}
}
