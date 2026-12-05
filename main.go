// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

// WMVPN is the OpenVPN and Psiphon helper of BrowserPilot. It opens each exit
// behind its own local SOCKS5 listener on 127.0.0.1.
//
// It is a separate executable because psiphon-tunnel-core and sing-openvpn are
// GPL-3.0 and are linked into nothing else of the app. The host app talks to
// it through JSON lines on stdin and stdout and through the SOCKS5 ports, and
// the process exits when its stdin closes, so it never outlives the app.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"sync"
)

// request is one JSON line from the host app. For op "open" exactly one of
// OpenVPN and Psiphon is set. Probe (host:port) makes the exit prove itself
// with a TLS handshake before it is reported open; ViaSocks ("127.0.0.1:port",
// loopback only) makes the exit reach its server through that SOCKS5 entry
// and nothing else. Op "close" takes the Port of an open exit.
type request struct {
	ID       int            `json:"id"`
	Op       string         `json:"op"`
	OpenVPN  *openvpnConfig `json:"openvpn,omitempty"`
	Psiphon  *psiphonConfig `json:"psiphon,omitempty"`
	Probe    string         `json:"probe,omitempty"`
	ViaSocks string         `json:"viaSocks,omitempty"`
	Port     int            `json:"port,omitempty"`
}

// answer is the reply to the request with the same ID. Reason is a stable
// code for a failure of the exit itself; an Error without one is a fault of
// the request.
type answer struct {
	ID     int    `json:"id"`
	Port   int    `json:"port,omitempty"`
	Error  string `json:"error,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type openExit struct {
	exit     exit
	listener net.Listener
	// closed is closed when the host app closes the exit.
	closed chan struct{}
}

// event is a line the host app did not ask for, so it has no id:
// {"event":"down","port":P,"reason":R} says the exit on port P lost its
// server for good.
type event struct {
	Event  string `json:"event"`
	Port   int    `json:"port"`
	Reason string `json:"reason,omitempty"`
}

var (
	out     = json.NewEncoder(os.Stdout)
	outLock sync.Mutex
	exits   = map[int]*openExit{}
	lock    sync.Mutex
	dataDir string
)

func reply(a any) {
	outLock.Lock()
	defer outLock.Unlock()
	if err := out.Encode(a); err != nil {
		fmt.Fprintln(os.Stderr, "write answer:", err)
		os.Exit(1)
	}
}

func main() {
	debug.SetGCPercent(30)
	flag.StringVar(&dataDir, "data", "", "folder of the Psiphon datastore")
	flag.Parse()
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 64*1024), 1024*1024)
	for in.Scan() {
		var req request
		if err := json.Unmarshal(in.Bytes(), &req); err != nil {
			fmt.Fprintln(os.Stderr, "bad request:", err)
			continue
		}
		// Opening an exit takes seconds; other requests are served meanwhile.
		switch req.Op {
		case "open":
			go func() { reply(open(req)) }()
		case "close":
			closeExit(req.Port)
			reply(answer{ID: req.ID})
		default:
			reply(answer{ID: req.ID, Error: "unknown op " + req.Op})
		}
	}
	lock.Lock()
	for port := range exits {
		closeExitLocked(port)
	}
	lock.Unlock()
	closePsiphonStore()
}

func open(req request) answer {
	var e exit
	var err error
	var via *entry
	if req.ViaSocks != "" {
		if via, err = parseEntry(req.ViaSocks); err != nil {
			return failed(req.ID, err)
		}
	}
	switch {
	case req.OpenVPN != nil:
		e, err = startOpenVPN(*req.OpenVPN, via)
	case req.Psiphon != nil:
		e, err = startPsiphon(dataDir, *req.Psiphon, req.Probe, via)
	default:
		return answer{ID: req.ID, Error: "no exit"}
	}
	if err != nil {
		return failed(req.ID, err)
	}
	if req.Probe != "" && req.Psiphon == nil {
		if err := probe(e, req.Probe); err != nil {
			e.close()
			return answer{ID: req.ID, Error: err.Error(), Reason: reasonNoAnswer}
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.close()
		return answer{ID: req.ID, Error: err.Error(), Reason: reasonUnreachable}
	}
	port := listener.Addr().(*net.TCPAddr).Port
	lock.Lock()
	x := &openExit{exit: e, listener: listener, closed: make(chan struct{})}
	exits[port] = x
	lock.Unlock()
	go serveSocks(listener, e)
	if r, ok := e.(lostReporter); ok {
		go announceLoss(port, r.lost(), x.closed)
	}
	return answer{ID: req.ID, Port: port}
}

// announceLoss tells the host app once that the exit on port lost its server,
// unless the host app closed it first.
func announceLoss(port int, l *lostSignal, closed <-chan struct{}) {
	select {
	case <-l.ch:
		select {
		case <-closed:
		default:
			reply(event{Event: "down", Port: port, Reason: l.reason})
		}
	case <-closed:
	}
}

func failed(id int, err error) answer {
	if f, ok := err.(failure); ok {
		fmt.Fprintf(os.Stderr, "exit failed (%s): %v\n", f.reason, f.err)
		return answer{ID: id, Error: f.err.Error(), Reason: f.reason}
	}
	fmt.Fprintf(os.Stderr, "exit refused: %v\n", err)
	return answer{ID: id, Error: err.Error()}
}

func closeExit(port int) {
	lock.Lock()
	defer lock.Unlock()
	closeExitLocked(port)
}

func closeExitLocked(port int) {
	x, ok := exits[port]
	if !ok {
		return
	}
	delete(exits, port)
	close(x.closed)
	_ = x.listener.Close()
	x.exit.close()
}
