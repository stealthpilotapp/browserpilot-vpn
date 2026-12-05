// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// How many names one UDP association resolves at once, and how long it
// remembers an answer: datagrams to a name must not wait one by one for the
// exit's DNS.
const (
	udpResolveConcurrency = 16
	udpResolveTTL         = 60 * time.Second
	udpResolveTimeout     = 10 * time.Second
)

// serveUDP answers a UDP ASSOCIATE: a UDP socket on the loopback relays the
// client's datagrams (SOCKS5 header in front; IPv4, IPv6 or domain addresses)
// into the exit and what comes back to the client. One client address is
// served per association, the one that sends first, and the association ends
// with the control connection.
func serveUDP(control net.Conn, e udpExit) {
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		socksReply(control, repFailure)
		return
	}
	defer relay.Close()
	far, err := e.listenUDP()
	if err != nil {
		socksReply(control, repFailure)
		return
	}
	defer far.Close()

	port := relay.LocalAddr().(*net.UDPAddr).Port
	reply := []byte{socksVersion, repSuccess, 0, atypIPv4, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, err := control.Write(reply); err != nil {
		return
	}
	_ = control.SetDeadline(time.Time{})

	a := &udpAssociation{relay: relay, far: far, exit: e, names: map[string]resolvedName{}, slots: make(chan struct{}, udpResolveConcurrency)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.fromClient(ctx)
	go a.fromFar()
	// The client closing the control connection (or dying) ends the association.
	_, _ = io.Copy(io.Discard, control)
}

type resolvedName struct {
	ip      netip.Addr
	until   time.Time
	allowed bool
}

type udpAssociation struct {
	relay *net.UDPConn
	far   net.PacketConn
	exit  udpExit
	slots chan struct{}

	mu     sync.Mutex
	client *net.UDPAddr
	names  map[string]resolvedName
}

// fromClient sends the client's datagrams into the exit.
func (a *udpAssociation) fromClient(ctx context.Context) {
	buf := make([]byte, 65535)
	for {
		n, src, err := a.relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if !a.accept(src) {
			continue
		}
		data, to, ok := parseUDPDatagram(buf[:n])
		if !ok {
			continue
		}
		host, port, err := udpTarget(to)
		if err != nil || port == 0 || !AllowedHost(host) {
			continue
		}
		payload := append([]byte(nil), data...)
		if ip, err := netip.ParseAddr(host); err == nil {
			a.send(ip, port, payload)
			continue
		}
		a.sendNamed(ctx, host, port, payload)
	}
}

// accept admits the datagrams of the first client address only.
func (a *udpAssociation) accept(src *net.UDPAddr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.client == nil {
		a.client = src
	}
	return a.client.IP.Equal(src.IP) && a.client.Port == src.Port
}

// send writes a datagram to ip if the exit carries traffic to it. A datagram
// the exit refuses is dropped, as UDP does.
func (a *udpAssociation) send(ip netip.Addr, port int, payload []byte) {
	if !ip.Is4() || !destAllowed(ip) {
		return
	}
	_, _ = a.far.WriteTo(payload, &net.UDPAddr{IP: ip.AsSlice(), Port: port})
}

// sendNamed resolves a name on the exit's far side (once a minute per name)
// and sends the datagram to the address it stands for.
func (a *udpAssociation) sendNamed(ctx context.Context, host string, port int, payload []byte) {
	a.mu.Lock()
	known, ok := a.names[host]
	a.mu.Unlock()
	if ok && time.Now().Before(known.until) {
		if known.allowed {
			a.send(known.ip, port, payload)
		}
		return
	}
	select {
	case a.slots <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-a.slots }()
		lookup, cancel := context.WithTimeout(ctx, udpResolveTimeout)
		defer cancel()
		ip, err := a.exit.resolveDest(lookup, host)
		if err != nil {
			a.remember(host, resolvedName{until: time.Now().Add(udpResolveTTL)})
			return
		}
		a.remember(host, resolvedName{ip: ip, allowed: true, until: time.Now().Add(udpResolveTTL)})
		a.send(ip, port, payload)
	}()
}

func (a *udpAssociation) remember(host string, r resolvedName) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.names[host] = r
}

// fromFar hands what the exit receives to the client, from the address it
// came from.
func (a *udpAssociation) fromFar() {
	buf := make([]byte, 65535)
	for {
		n, from, err := a.far.ReadFrom(buf)
		if err != nil {
			return
		}
		src, ok := from.(*net.UDPAddr)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(src.IP)
		if !ok || !destAllowed(ip.Unmap()) {
			continue
		}
		a.mu.Lock()
		client := a.client
		a.mu.Unlock()
		if client == nil {
			continue
		}
		atyp, address, err := socksAddress(ip.Unmap().String())
		if err != nil {
			continue
		}
		msg := make([]byte, 0, 4+len(address)+2+n)
		msg = append(msg, 0, 0, 0, atyp)
		msg = append(msg, address...)
		msg = append(msg, byte(src.Port>>8), byte(src.Port))
		msg = append(msg, buf[:n]...)
		_, _ = a.relay.WriteToUDP(msg, client)
	}
}
