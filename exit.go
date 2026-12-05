// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// exit is one open exit: something a SOCKS5 connection can be dialed through.
// Names are resolved on its far side.
type exit interface {
	dial(ctx context.Context, host string, port int) (net.Conn, error)
	close()
}

// udpExit is an exit that also carries UDP: listenUDP gives a socket that
// sends to any *net.UDPAddr through the exit; resolveDest turns a destination
// host into the address to send to, refusing what the exit does not carry.
type udpExit interface {
	exit
	listenUDP() (net.PacketConn, error)
	resolveDest(ctx context.Context, host string) (netip.Addr, error)
}

// failure is an exit failure with a reason code the host app understands;
// any other error in an answer is a fault of the request.
type failure struct {
	reason string
	err    error
}

func (f failure) Error() string { return f.err.Error() }
func (f failure) Unwrap() error { return f.err }

const (
	reasonAuth        = "proxy_auth_failed"
	reasonUnreachable = "proxy_unreachable"
	reasonNoAnswer    = "tunnel_no_answer"
)

// viaFailure names why an exit behind an entry could not start: the entry
// itself failing comes before whatever the exit's library made of it.
func viaFailure(via *entry, fallback error) error {
	if via != nil {
		if fault := via.faulted(); fault != nil {
			return failure{reasonEntry, fault}
		}
	}
	return fallback
}

// probeTimeout bounds one TLS handshake through an exit.
const probeTimeout = 10 * time.Second

// probe makes a TLS handshake with target (host:port) through the exit. The
// certificate is not verified: only that something answered through the
// exit is asked.
func probe(e exit, target string) error {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("bad probe target: %w", err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return fmt.Errorf("bad probe target: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	conn, err := e.dial(ctx, host, port)
	if err != nil {
		return err
	}
	defer conn.Close()
	config := &tls.Config{InsecureSkipVerify: true}
	if net.ParseIP(host) == nil {
		config.ServerName = host
	}
	if err := tls.Client(conn, config).HandshakeContext(ctx); err != nil {
		return fmt.Errorf("nothing answered through the exit: %w", err)
	}
	return nil
}

var errNoProbe = errors.New("a Psiphon exit needs a probe target")
