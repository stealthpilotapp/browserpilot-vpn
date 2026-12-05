// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"strconv"
	"strings"
)

// Profile is what the native client needs from an OpenVPN client profile.
type Profile struct {
	Host   string
	Port   uint16
	Proto  string // tcp or udp
	Cipher string
	// Ciphers are the data-channel ciphers offered for negotiation: the
	// profile's data-ciphers, else its explicit cipher, else OpenVPN 2.6's
	// default list (a profile without a cipher expects a GCM server).
	Ciphers []string
	Auth    string
	CA      []byte
	Cert    []byte
	Key     []byte
	// TLSAuth and KeyDirection carry an inline tls-auth key, if any.
	TLSAuth      []byte
	KeyDirection int
	// TLSCrypt carries an inline tls-crypt key, if any.
	TLSCrypt []byte
	// Compression is the profile's comp-lzo/compress directive, if any.
	Compression string
	// AuthUserPass is set when the profile asks for a username and
	// password.
	AuthUserPass bool
	// Username and Password come from an inline <auth-user-pass> block.
	Username, Password string
}

// credentials answers the relay's auth-user-pass request: the login the
// request gives, else the profile's own inline one, else VPN Gate's public
// "vpn"/"vpn" (its relays take any login and some refuse none).
func (p Profile) credentials(username, password string) (string, string) {
	switch {
	case username != "":
		return username, password
	case p.Username != "":
		return p.Username, p.Password
	}
	return "vpn", "vpn"
}

// ParseProfile reads the directives the client needs; everything else in
// the profile (routing, DNS, scripts) is not this client's business.
func ParseProfile(text []byte) Profile {
	p := Profile{Proto: "udp", Cipher: "AES-128-CBC", Auth: "SHA1", KeyDirection: -1}
	var block string
	var body bytes.Buffer
	explicitCipher := false
	for _, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(line)
		if block != "" {
			if line == "</"+block+">" {
				content := append([]byte(nil), body.Bytes()...)
				switch block {
				case "ca":
					p.CA = content
				case "cert":
					p.Cert = content
				case "key":
					p.Key = content
				case "tls-auth":
					p.TLSAuth = content
				case "tls-crypt":
					p.TLSCrypt = content
				case "auth-user-pass":
					lines := strings.SplitN(strings.TrimSpace(string(content)), "\n", 2)
					if len(lines) == 2 {
						p.AuthUserPass = true
						p.Username, p.Password = strings.TrimSpace(lines[0]), strings.TrimSpace(lines[1])
					}
				}
				block, body = "", bytes.Buffer{}
				continue
			}
			body.WriteString(line + "\n")
			continue
		}
		if strings.HasPrefix(line, "<") && strings.HasSuffix(line, ">") && !strings.HasPrefix(line, "</") {
			block = strings.Trim(line, "<>")
			continue
		}
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") || strings.HasPrefix(f[0], ";") {
			continue
		}
		switch f[0] {
		case "auth-user-pass":
			p.AuthUserPass = true
		case "remote":
			// The first remote is the exit's server; the others are failover
			// addresses of the same service, and an exit stays on one.
			if p.Host != "" {
				continue
			}
			if len(f) > 1 {
				p.Host = f[1]
			}
			if len(f) > 2 {
				n, _ := strconv.Atoi(f[2])
				p.Port = uint16(n)
			}
			if len(f) > 3 {
				p.Proto = protoName(f[3])
			}
		case "proto":
			if len(f) > 1 {
				p.Proto = protoName(f[1])
			}
		case "port", "rport":
			if len(f) > 1 {
				n, _ := strconv.Atoi(f[1])
				p.Port = uint16(n)
			}
		case "cipher", "data-ciphers-fallback":
			if len(f) > 1 {
				p.Cipher = f[1]
				explicitCipher = true
			}
		case "data-ciphers", "ncp-ciphers":
			if len(f) > 1 {
				p.Ciphers = strings.Split(f[1], ":")
			}
		case "auth":
			if len(f) > 1 {
				p.Auth = f[1]
			}
		case "key-direction":
			if len(f) > 1 {
				p.KeyDirection, _ = strconv.Atoi(f[1])
			}
		case "comp-lzo":
			p.Compression = "lzo"
		case "compress":
			if len(f) > 1 {
				p.Compression = f[1]
			} else {
				p.Compression = "stub"
			}
		}
	}
	if p.Port == 0 {
		p.Port = 1194
	}
	switch {
	case len(p.Ciphers) > 0:
	case explicitCipher:
		p.Ciphers = []string{p.Cipher}
	default:
		p.Ciphers = []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}
	}
	return p
}

func protoName(v string) string {
	v = strings.ToLower(v)
	switch {
	case strings.HasPrefix(v, "tcp"):
		return "tcp"
	default:
		return "udp"
	}
}
