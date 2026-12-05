// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"net/netip"
	"testing"
)

func TestAllowed(t *testing.T) {
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "104.28.0.1", "2606:4700::1111", "64:ff9b::808:808", "::ffff:8.8.8.8", "172.32.0.1", "100.128.0.1"} {
		if !Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s must be allowed", s)
		}
	}
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254", "100.64.0.1",
		"0.0.0.0", "255.255.255.255", "224.0.0.251", "::1", "::", "fe80::1", "fd00::1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:192.168.1.1", "64:ff9b::a00:1", "64:ff9b::7f00:1", "2001:db8::1"} {
		if Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s must be refused", s)
		}
	}
}

func TestAllowedHost(t *testing.T) {
	for _, h := range []string{"example.com", "www.google.com.", "[2606:4700::1111]", "8.8.8.8"} {
		if !AllowedHost(h) {
			t.Errorf("%s must be allowed", h)
		}
	}
	for _, h := range []string{"localhost", "LOCALHOST.", "api.localhost", "router", "nas.local", "metadata.google.internal",
		"printer.home.arpa", "box.lan", "127.0.0.1", "[::1]", "169.254.169.254", ""} {
		if AllowedHost(h) {
			t.Errorf("%s must be refused", h)
		}
	}
}
