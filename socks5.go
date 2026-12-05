// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

// The local SOCKS5 of one exit: TCP CONNECT with IPv4, IPv6 and domain
// addresses (a domain is resolved on the far side of the exit), and, for an
// exit that carries UDP (udpExit), UDP ASSOCIATE; no authentication. It
// listens on 127.0.0.1 only. An exit that carries no UDP (Psiphon) answers
// UDP ASSOCIATE with "command not supported".

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"time"
)

const (
	socksVersion = 5

	cmdConnect      = 1
	cmdUDPAssociate = 3

	atypIPv4   = 1
	atypDomain = 3
	atypIPv6   = 4

	repSuccess            = 0
	repFailure            = 1
	repNotAllowed         = 2
	repHostUnreachable    = 4
	repCommandUnsupported = 7
	repAtypUnsupported    = 8
)

// How long a client may take to say what it wants, and an exit to connect.
const (
	handshakeTimeout = 15 * time.Second
	connectTimeout   = 30 * time.Second
)

func serveSocks(listener net.Listener, e exit) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go handleSocks(conn, e)
	}
}

func handleSocks(conn net.Conn, e exit) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	cmd, host, port, rep := readRequest(conn)
	if rep != repSuccess {
		socksReply(conn, rep)
		return
	}
	if cmd == cmdUDPAssociate {
		u, ok := e.(udpExit)
		if !ok {
			socksReply(conn, repCommandUnsupported)
			return
		}
		serveUDP(conn, u)
		return
	}
	if !AllowedHost(host) {
		socksReply(conn, repNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	remote, err := e.dial(ctx, host, port)
	cancel()
	if err != nil {
		if errors.Is(err, ErrNotAllowed) {
			socksReply(conn, repNotAllowed)
		} else {
			socksReply(conn, repHostUnreachable)
		}
		return
	}
	defer remote.Close()
	_ = conn.SetDeadline(time.Time{})
	socksReply(conn, repSuccess)
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(remote, conn); done <- struct{}{} }()
	go func() { _, _ = io.Copy(conn, remote); done <- struct{}{} }()
	<-done
}

// readRequest does the greeting and reads the request; rep is repSuccess or
// the reply to refuse it with. cmd is CONNECT or UDP ASSOCIATE; for the
// latter host and port are where the client says it will send from.
func readRequest(conn net.Conn) (cmd byte, host string, port int, rep byte) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != socksVersion {
		return 0, "", 0, repFailure
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return 0, "", 0, repFailure
	}
	noAuth := false
	for _, m := range methods {
		noAuth = noAuth || m == 0
	}
	if !noAuth {
		_, _ = conn.Write([]byte{socksVersion, 0xff})
		return 0, "", 0, 0xff
	}
	if _, err := conn.Write([]byte{socksVersion, 0}); err != nil {
		return 0, "", 0, repFailure
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != socksVersion {
		return 0, "", 0, repFailure
	}
	var address []byte
	switch req[3] {
	case atypIPv4, atypIPv6:
		address = make([]byte, map[byte]int{atypIPv4: 4, atypIPv6: 16}[req[3]])
	case atypDomain:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil || length[0] == 0 {
			return 0, "", 0, repFailure
		}
		address = make([]byte, length[0])
	default:
		return 0, "", 0, repAtypUnsupported
	}
	if _, err := io.ReadFull(conn, address); err != nil {
		return 0, "", 0, repFailure
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		return 0, "", 0, repFailure
	}
	if req[1] != cmdConnect && req[1] != cmdUDPAssociate {
		return 0, "", 0, repCommandUnsupported // BIND
	}
	if req[3] == atypDomain {
		host = string(address)
	} else {
		host = net.IP(address).String()
	}
	return req[1], host, int(portBytes[0])<<8 | int(portBytes[1]), repSuccess
}

func socksReply(conn net.Conn, rep byte) {
	if rep == 0xff {
		return
	}
	_, _ = conn.Write([]byte{socksVersion, rep, 0, atypIPv4, 0, 0, 0, 0, 0, 0})
}
