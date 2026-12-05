// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

// Destination policy: a client may reach only public internet addresses
// through an exit.
//
// Through an exit, a private address is someone else's network: the loopback
// and LAN of the machine that carries the exit, a cloud's metadata service at
// 169.254.169.254, or this host's own services when a library dials directly.
// The ranges below are the ones IANA's special-purpose registries mark as not
// globally reachable, plus multicast.

package main

import (
	"errors"
	"net/netip"
	"strings"
)

// ErrNotAllowed is returned for a destination outside the public internet.
var ErrNotAllowed = errors.New("destination not allowed: not a public internet address")

var blocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		// IPv4 (RFC 6890 and the IANA IPv4 special-purpose registry)
		"0.0.0.0/8",       // "this" network
		"10.0.0.0/8",      // private
		"100.64.0.0/10",   // shared address space (CGN)
		"127.0.0.0/8",     // loopback
		"169.254.0.0/16",  // link-local, cloud metadata
		"172.16.0.0/12",   // private
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // documentation
		"192.88.99.0/24",  // deprecated 6to4 relay anycast
		"192.168.0.0/16",  // private
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // documentation
		"203.0.113.0/24",  // documentation
		"224.0.0.0/4",     // multicast
		"240.0.0.0/4",     // reserved, and 255.255.255.255
		// IPv6 (IANA IPv6 special-purpose registry)
		"::/128",         // unspecified
		"::1/128",        // loopback
		"64:ff9b:1::/48", // local-use IPv4/IPv6 translation
		"100::/64",       // discard-only
		"2001:db8::/32",  // documentation
		"3fff::/20",      // documentation
		"fc00::/7",       // unique local
		"fe80::/10",      // link-local
		"fec0::/10",      // deprecated site-local
		"ff00::/8",       // multicast
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// nat64 embeds an IPv4 address in its last 32 bits (RFC 6052).
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Allowed reports whether a is a public internet address.
func Allowed(a netip.Addr) bool {
	a = a.Unmap()
	if nat64.Contains(a) {
		b := a.As16()
		return Allowed(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}))
	}
	if !a.IsValid() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// AllowedHost reports whether host (a name or an address literal, without
// a port) may be dialed. A name is allowed unless it names this machine or
// the local network by itself; where it resolves is checked by whoever
// resolves it.
func AllowedHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if a, err := netip.ParseAddr(host); err == nil {
		return Allowed(a)
	}
	if host == "" || !strings.Contains(host, ".") {
		return false // "localhost", "router", "nas": single-label names are local
	}
	for _, suffix := range []string{".localhost", ".local", ".internal", ".home.arpa", ".lan"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}
