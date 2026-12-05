// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import "testing"

const sample = `client
dev tun
proto tcp
remote vpn.example.net 443
remote backup.example.net 1194 udp
cipher AES-256-CBC
auth SHA512
auth-user-pass
key-direction 1
<ca>
CA-TEXT
</ca>
<tls-auth>
AUTH-TEXT
</tls-auth>
`

func TestParseProfileReadsTheFirstRemoteAndInlineBlocks(t *testing.T) {
	p := ParseProfile([]byte(sample))
	if p.Host != "vpn.example.net" || p.Port != 443 || p.Proto != "tcp" {
		t.Fatalf("remote %s:%d %s", p.Host, p.Port, p.Proto)
	}
	if p.Cipher != "AES-256-CBC" || p.Auth != "SHA512" || !p.AuthUserPass || p.KeyDirection != 1 {
		t.Fatalf("settings %+v", p)
	}
	if string(p.CA) != "CA-TEXT\n" || string(p.TLSAuth) != "AUTH-TEXT\n" || len(p.TLSCrypt) != 0 {
		t.Fatalf("blocks %q %q", p.CA, p.TLSAuth)
	}
	if len(p.Ciphers) != 1 || p.Ciphers[0] != "AES-256-CBC" {
		t.Fatalf("an explicit cipher is the only one offered: %v", p.Ciphers)
	}
}

func TestParseProfileDefaults(t *testing.T) {
	p := ParseProfile([]byte("remote 1.2.3.4\r\n; remote 5.6.7.8\r\n"))
	if p.Host != "1.2.3.4" || p.Port != 1194 || p.Proto != "udp" || p.AuthUserPass {
		t.Fatalf("%+v", p)
	}
	if len(p.Ciphers) != 3 || p.Ciphers[0] != "AES-256-GCM" {
		t.Fatalf("default ciphers %v", p.Ciphers)
	}
	if ParseProfile([]byte("client\n")).Host != "" {
		t.Fatal("a profile with no remote has no host")
	}
}

func TestCredentialsPreferTheRequestThenTheProfile(t *testing.T) {
	inline := ParseProfile([]byte("auth-user-pass\nremote h\n<auth-user-pass>\nu\np\n</auth-user-pass>\n"))
	if u, pw := inline.credentials("a", "b"); u != "a" || pw != "b" {
		t.Fatalf("request first: %s %s", u, pw)
	}
	if u, pw := inline.credentials("", ""); u != "u" || pw != "p" {
		t.Fatalf("inline next: %s %s", u, pw)
	}
	if u, pw := ParseProfile([]byte("auth-user-pass\nremote h\n")).credentials("", ""); u != "vpn" || pw != "vpn" {
		t.Fatalf("VPN Gate last: %s %s", u, pw)
	}
}
