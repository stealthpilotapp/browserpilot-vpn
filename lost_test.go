// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"errors"
	"testing"
	"time"
)

func TestLostSignalKeepsTheFirstReason(t *testing.T) {
	l := newLostSignal()
	l.fire("first")
	l.fire("second")
	select {
	case <-l.ch:
	default:
		t.Fatal("the signal did not fire")
	}
	if l.reason != "first" {
		t.Fatalf("reason %q, want first", l.reason)
	}
}

func TestPsiphonTunnelMissingBeyondEstablishTimeoutIsLost(t *testing.T) {
	e := &psiphonExit{signal: newLostSignal()}
	missing := errors.New("no active tunnels")
	e.tunnelState(missing)
	e.tunnelState(missing)
	select {
	case <-e.signal.ch:
		t.Fatal("a tunnel missing for an instant is the controller reconnecting, not a loss")
	default:
	}
	e.tunnelState(nil)
	if !e.missingSince.IsZero() {
		t.Fatal("a tunnel that is back resets the clock")
	}
	e.tunnelState(missing)
	e.mu.Lock()
	e.missingSince = time.Now().Add(-psiphonEstablishTimeout - time.Second)
	e.mu.Unlock()
	e.tunnelState(missing)
	select {
	case <-e.signal.ch:
	default:
		t.Fatal("a tunnel missing past the establish timeout must fire")
	}
}
