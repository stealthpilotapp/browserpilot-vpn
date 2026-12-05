// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// fakeExit records what it was asked to dial and hands out one end of a pipe.
type fakeExit struct {
	mu    sync.Mutex
	asked []string
	err   error
	peer  chan net.Conn
}

func newFakeExit() *fakeExit { return &fakeExit{peer: make(chan net.Conn, 1)} }

func (f *fakeExit) dial(_ context.Context, host string, port int) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, net.JoinHostPort(host, itoa(port)))
	if f.err != nil {
		return nil, f.err
	}
	near, far := net.Pipe()
	f.peer <- far
	return near, nil
}

func (f *fakeExit) close() {}

func itoa(n int) string { return fmt.Sprintf("%05d", n) }

func client(t *testing.T, e exit) net.Conn {
	t.Helper()
	near, far := net.Pipe()
	go handleSocks(far, e)
	t.Cleanup(func() { near.Close() })
	_ = near.SetDeadline(time.Now().Add(5 * time.Second))
	return near
}

func greet(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2)
	if _, err := io.ReadFull(c, got); err != nil || got[0] != 5 || got[1] != 0 {
		t.Fatalf("greeting answer %v, %v", got, err)
	}
}

func ask(t *testing.T, c net.Conn, cmd, atyp byte, address []byte, port uint16) byte {
	t.Helper()
	msg := append([]byte{5, cmd, 0, atyp}, address...)
	msg = append(msg, byte(port>>8), byte(port))
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 10)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("reply: %v", err)
	}
	return got[1]
}

func TestConnectAddressTypes(t *testing.T) {
	domain := append([]byte{11}, "example.com"...)
	for _, c := range []struct {
		name    string
		atyp    byte
		address []byte
		want    string
	}{
		{"ipv4", atypIPv4, []byte{8, 8, 8, 8}, "8.8.8.8:00443"},
		{"ipv6", atypIPv6, net.ParseIP("2606:4700::1111"), "[2606:4700::1111]:00443"},
		{"domain", atypDomain, domain, "example.com:00443"},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newFakeExit()
			conn := client(t, e)
			greet(t, conn)
			if rep := ask(t, conn, cmdConnect, c.atyp, c.address, 443); rep != repSuccess {
				t.Fatalf("reply %d", rep)
			}
			far := <-e.peer
			defer far.Close()
			go func() { _, _ = far.Write([]byte("pong")) }()
			got := make([]byte, 4)
			if _, err := io.ReadFull(conn, got); err != nil || string(got) != "pong" {
				t.Fatalf("relay: %q, %v", got, err)
			}
			if e.asked[0] != c.want {
				t.Fatalf("dialed %s, want %s", e.asked[0], c.want)
			}
		})
	}
}

func TestUDPAssociateRefused(t *testing.T) {
	e := newFakeExit()
	conn := client(t, e)
	greet(t, conn)
	if rep := ask(t, conn, 3, atypIPv4, []byte{0, 0, 0, 0}, 0); rep != repCommandUnsupported {
		t.Fatalf("reply %d, want %d", rep, repCommandUnsupported)
	}
	if len(e.asked) != 0 {
		t.Fatal("UDP must not reach the exit")
	}
}

func TestPrivateDestinationsRefused(t *testing.T) {
	for _, host := range [][]byte{{127, 0, 0, 1}, {192, 168, 1, 1}, {169, 254, 169, 254}} {
		e := newFakeExit()
		conn := client(t, e)
		greet(t, conn)
		if rep := ask(t, conn, cmdConnect, atypIPv4, host, 80); rep != repNotAllowed {
			t.Fatalf("%v: reply %d, want %d", host, rep, repNotAllowed)
		}
		if len(e.asked) != 0 {
			t.Fatalf("%v reached the exit", host)
		}
	}
	e := newFakeExit()
	conn := client(t, e)
	greet(t, conn)
	name := append([]byte{9}, "localhost"...)
	if rep := ask(t, conn, cmdConnect, atypDomain, name, 80); rep != repNotAllowed {
		t.Fatalf("localhost: reply %d", rep)
	}
}

func TestUnreachableExitIsHostUnreachable(t *testing.T) {
	e := newFakeExit()
	e.err = errors.New("no route")
	conn := client(t, e)
	greet(t, conn)
	if rep := ask(t, conn, cmdConnect, atypIPv4, []byte{8, 8, 8, 8}, 443); rep != repHostUnreachable {
		t.Fatalf("reply %d", rep)
	}
}

func TestWrongVersionAndNoAuthMethodAreClosed(t *testing.T) {
	conn := client(t, newFakeExit())
	_, _ = conn.Write([]byte{4, 1, 0})
	got := make([]byte, 10)
	if n, _ := conn.Read(got); n > 0 && got[0] != 5 {
		t.Fatalf("answered a SOCKS4 greeting with %v", got[:n])
	}
	conn = client(t, newFakeExit())
	_, _ = conn.Write([]byte{5, 1, 2})
	answer := make([]byte, 2)
	if _, err := io.ReadFull(conn, answer); err != nil || answer[1] != 0xff {
		t.Fatalf("method answer %v, %v", answer, err)
	}
}
