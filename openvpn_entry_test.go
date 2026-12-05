// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

func testCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func profileFor(t *testing.T, proto string) openvpnConfig {
	t.Helper()
	return openvpnConfig{Config: "client\ndev tun\nproto " + proto + "\nremote vpn.example.test 1194\nauth-user-pass\n<ca>\n" + testCA(t) + "</ca>\n"}
}

// An OpenVPN exit given an entry reaches its server only through the entry,
// over TCP and over UDP, and sends the server's name to the entry as it is.
func TestOpenVPNConnectsToItsServerThroughTheEntry(t *testing.T) {
	t.Run("tcp", func(t *testing.T) {
		s := newSocksServer(t)
		s.connectRep["vpn.example.test:1194"] = repFailure
		_, err := startOpenVPN(profileFor(t, "tcp"), s.entry())
		var f failure
		if !errors.As(err, &f) || f.reason != reasonEntry {
			t.Fatalf("start: %v", err)
		}
		asked := s.asked()
		if len(asked) == 0 || asked[0] != (target{atypDomain, "vpn.example.test", 1194}) {
			t.Fatalf("the entry was asked for %+v", asked)
		}
	})
	t.Run("udp", func(t *testing.T) {
		s := newSocksServer(t)
		s.dropAfter = 1
		s.refuseAfterDrop = true
		_, err := startOpenVPN(profileFor(t, "udp"), s.entry())
		var f failure
		if !errors.As(err, &f) || f.reason != reasonEntry {
			t.Fatalf("start: %v", err)
		}
		sent := s.sent()
		if len(sent) == 0 || sent[0] != (target{atypDomain, "vpn.example.test", 1194}) {
			t.Fatalf("the entry was sent datagrams for %+v", sent)
		}
	})
}

func TestOpenVPNWithAnEntryThatIsGoneFailsAsEntryUnreachable(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		start := time.Now()
		_, err := startOpenVPN(profileFor(t, proto), &entry{addr: closedPort(t)})
		var f failure
		if !errors.As(err, &f) || f.reason != reasonEntry {
			t.Fatalf("%s: start: %v", proto, err)
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("%s: took %v to notice", proto, time.Since(start))
		}
	}
}
