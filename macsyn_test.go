// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// The first packet a fresh stack sends when it dials: its SYN.
func stackSYN(t *testing.T) (*userStack, []byte) {
	t.Helper()
	u, err := newUserStack(netip.MustParseAddr("10.0.0.2"), []netip.Addr{netip.MustParseAddr("10.0.0.53")}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(u.close)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		fa := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(netip.MustParseAddr("10.0.0.1").AsSlice()), Port: 443}
		if c, err := gonet.DialContextTCP(ctx, u.stack, fa, ipv4.ProtocolNumber); err == nil {
			c.Close()
		}
	}()
	buf := make([]byte, 1500)
	n, err := u.read(buf)
	if err != nil {
		t.Fatal(err)
	}
	return u, buf[:n]
}

func verifyChecksums(t *testing.T, packet []byte) {
	t.Helper()
	header := int(packet[0]&0x0f) * 4
	if checksum(packet[:header]) != 0 {
		t.Fatal("IPv4 header checksum")
	}
	if int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		t.Fatal("IPv4 total length")
	}
	n := len(packet) - header
	pseudo := append(append([]byte{}, packet[12:20]...), 0, 6, byte(n>>8), byte(n))
	if checksum(append(pseudo, packet[header:]...)) != 0 {
		t.Fatal("TCP checksum")
	}
}

func TestSYNIsShapedAsMacOS(t *testing.T) {
	u, syn := stackSYN(t)
	const header = 20
	tcp := syn[header:]
	if len(tcp) != 44 || tcp[12]>>4 != 11 {
		t.Fatalf("TCP header of %d bytes", len(tcp))
	}
	if tcp[13] != tcpFlagSYN|tcpFlagECE|tcpFlagCWR {
		t.Fatalf("first SYN flags %#x", tcp[13])
	}
	if !bytes.Equal(syn[4:8], []byte{0, 0, 0x40, 0}) {
		t.Fatalf("IP id and flags % x, want DF and id 0", syn[4:8])
	}
	if w := binary.BigEndian.Uint16(tcp[14:16]); w != 65535 {
		t.Fatalf("window %d", w)
	}
	options := tcp[20:]
	if options[0] != 2 || options[1] != 4 ||
		!bytes.Equal(options[4:12], []byte{1, 3, 3, macWindowScale, 1, 1, 8, 10}) ||
		!bytes.Equal(options[20:], []byte{4, 2, 0, 0}) {
		t.Fatalf("options % x", options)
	}
	if mss := binary.BigEndian.Uint16(options[2:4]); mss == 0 || mss > 1460 {
		t.Fatalf("MSS %d is not the stack's", mss)
	}
	if binary.BigEndian.Uint32(options[12:16]) == 0 {
		t.Fatal("the stack's timestamp was lost")
	}
	if syn[8] != 64 {
		t.Fatalf("TTL %d", syn[8])
	}
	verifyChecksums(t, syn)

	// The same SYN again is a retransmission: macOS drops ECN on it.
	again := make([]byte, 1500)
	copy(again, syn)
	again[header+13] = tcpFlagSYN
	size := u.syn.shape(again, len(syn))
	if again[header+13] != tcpFlagSYN || size != len(syn) {
		t.Fatalf("retransmitted SYN flags %#x", again[header+13])
	}
	verifyChecksums(t, again[:size])
}

func TestOtherPacketsAreUnchanged(t *testing.T) {
	d := newMacSYN()
	ack := []byte{0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 2, 1, 2, 3, 4,
		0xe7, 0x51, 1, 187, 0, 0, 0, 1, 0, 0, 0, 1, 0x50, tcpFlagACK, 0x10, 0, 0, 0, 0, 0}
	synack := append([]byte{}, ack...)
	synack[33] = tcpFlagSYN | tcpFlagACK
	synData := append(append([]byte{}, ack...), 'x')
	synData[3] = 41
	synData[33] = tcpFlagSYN
	udp := append([]byte{}, ack...)
	udp[9] = 17
	for name, packet := range map[string][]byte{"ACK": ack, "SYN-ACK": synack, "SYN with data": synData, "UDP": udp} {
		before := append([]byte{}, packet...)
		if size := d.shape(packet, len(packet)); size != len(before) || !bytes.Equal(packet, before) {
			t.Fatalf("%s was changed", name)
		}
	}
}

// Two stacks back to back: a connection opened with the shaped SYN carries
// data both ways.
func TestShapedConnectionCarriesData(t *testing.T) {
	old := destAllowed
	destAllowed = func(netip.Addr) bool { return true }
	t.Cleanup(func() { destAllowed = old })
	client, err := newUserStack(netip.MustParseAddr("10.9.0.1"), []netip.Addr{netip.MustParseAddr("10.9.0.2")}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	server, err := newUserStack(netip.MustParseAddr("10.9.0.2"), []netip.Addr{netip.MustParseAddr("10.9.0.2")}, 1500)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.close(); server.close() })
	pump := func(from, to *userStack) {
		buf := make([]byte, 2000)
		for {
			n, err := from.read(buf)
			if err != nil {
				return
			}
			if err := to.write(buf[:n]); err != nil {
				return
			}
		}
	}
	go pump(client, server)
	go pump(server, client)

	fa := tcpip.FullAddress{NIC: nicID, Addr: tcpip.AddrFromSlice(netip.MustParseAddr("10.9.0.2").AsSlice()), Port: 8080}
	listener, err := gonet.ListenTCP(server.stack, fa, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	payload := bytes.Repeat([]byte("shaped SYN "), 50000)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		io.Copy(conn, io.LimitReader(conn, int64(len(payload))))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := client.dial(ctx, "10.9.0.2", 8080)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	go conn.Write(payload)
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, echoed); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(echoed, payload) {
		t.Fatal("the echoed data differs")
	}
}
