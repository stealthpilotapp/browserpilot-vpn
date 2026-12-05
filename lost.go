// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import "sync"

// lostSignal is how an exit says it lost its server for good. An exit is
// pinned to one server (one OpenVPN remote, one Psiphon entry), so a
// reconnect to it is no change of exit and says nothing; only an exit that
// can no longer reach that server does. The host app hears it as an
// unsolicited {"event":"down","port":P,"reason":R} line.
type lostSignal struct {
	once   sync.Once
	ch     chan struct{}
	reason string
}

func newLostSignal() *lostSignal { return &lostSignal{ch: make(chan struct{})} }

// fire records the first reason; later calls change nothing.
func (l *lostSignal) fire(reason string) {
	l.once.Do(func() {
		l.reason = reason
		close(l.ch)
	})
}

// lostReporter is implemented by an exit that can lose its server.
type lostReporter interface {
	lost() *lostSignal
}
