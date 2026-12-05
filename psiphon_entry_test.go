// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
)

func psiphonViaConfig(t *testing.T, via *entry) *psiphon.Config {
	t.Helper()
	config, err := psiphonSettings(t.TempDir(), "", false, via)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

// With an entry the dialers of a Psiphon controller send TCP and UDP through
// the entry and resolve names there; the controller's own resolver, which
// would ask the host's DNS servers, is never reached.
func TestPsiphonDialersGoThroughTheEntry(t *testing.T) {
	s := newSocksServer(t)
	s.names["vpn.example.test."] = net.ParseIP("203.0.113.77")
	via := s.entry()
	config := psiphonViaConfig(t, via)
	dialConfig := &psiphon.DialConfig{
		Entry: config.Entry,
		ResolveIP: func(context.Context, string) ([]net.IP, error) {
			return nil, errors.New("the host's resolver was used")
		},
	}

	conn, err := psiphon.DialTCP(testContext(t), "vpn.example.test:443", dialConfig)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("tcp"))
	got := make([]byte, 3)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "tcp" {
		t.Fatalf("TCP echo %q, %v", got, err)
	}
	conn.Close()
	asked := s.asked()
	last := asked[len(asked)-1]
	if last != (target{atypIPv4, "203.0.113.77", 443}) {
		t.Fatalf("the entry was asked for %+v", asked)
	}

	pc, remote, err := psiphon.NewPacketConn(testContext(t), "udp", false, "", "vpn.example.test:443", dialConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	if !remote.IP.Equal(net.ParseIP("203.0.113.77")) || remote.Port != 443 {
		t.Fatalf("remote %v", remote)
	}
	if _, err := pc.WriteTo([]byte("udp"), remote); err != nil {
		t.Fatal(err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 10)
	n, from, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "udp" || from.String() != remote.String() {
		t.Fatalf("UDP echo %q from %v, %v", buf[:n], from, err)
	}
	if _, _, err := psiphon.NewPacketConn(testContext(t), "udp", true, "", "vpn.example.test:443", dialConfig); err == nil {
		t.Fatal("a connected UDP socket was made through an entry")
	}
}

func TestPsiphonThroughAnEntryLeavesOutProtocolsWithSocketsOfTheirOwn(t *testing.T) {
	config := psiphonViaConfig(t, &entry{addr: "127.0.0.1:1"})
	if config.Entry == nil || len(config.LimitTunnelProtocols) == 0 {
		t.Fatal("the entry and the protocol limit were not set")
	}
	var quic bool
	for _, p := range config.LimitTunnelProtocols {
		if protocol.TunnelProtocolUsesInproxy(p) || protocol.TunnelProtocolUsesRefractionNetworking(p) {
			t.Errorf("%s dials with sockets of its own", p)
		}
		quic = quic || p == protocol.TUNNEL_PROTOCOL_QUIC_OBFUSCATED_SSH
	}
	if !quic {
		t.Error("QUIC-OSSH goes through the entry and must stay")
	}
	direct := psiphonViaConfig(t, nil)
	if direct.Entry != nil || len(direct.LimitTunnelProtocols) != 0 {
		t.Fatal("an exit without an entry must be configured as before")
	}
}
