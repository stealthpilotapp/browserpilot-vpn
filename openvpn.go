// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	openvpn "github.com/sagernet/sing-openvpn"
	"github.com/sagernet/sing/common/logger"
)

// openvpnReadyTimeout bounds how long an OpenVPN exit may take to be ready:
// the TLS handshake with the server and the address it pushes.
const openvpnReadyTimeout = 30 * time.Second

var fallbackDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}

// entryMTU is the stack's MTU when OpenVPN's UDP goes through an entry: each datagram rides
// inside the entry's own packets (WARP and WireGuard carry 1280), and a datagram
// that does not fit is dropped, not split. A smaller stack MTU makes TCP inside
// the tunnel ask for segments that fit with OpenVPN's and the entry's overhead.
const entryMTU = 1100

// openvpnExit is an OpenVPN client in userspace: its packets go to a gVisor
// stack inside this process, so no tun device and no root are needed.
type openvpnExit struct {
	client *openvpn.Client
	cancel context.CancelFunc
	mu     sync.Mutex
	stack  *userStack
	ready  chan struct{}
	signal *lostSignal
	// Its UDP goes through an entry, so its packets stay within entryMTU.
	small bool
}

func (e *openvpnExit) lost() *lostSignal { return e.signal }

type openvpnConfig struct {
	Config   string `json:"config"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// startOpenVPN raises the exit; with `via` its connection to the server (TCP
// or UDP, the server given as a name or an address) is made through the entry.
func startOpenVPN(c openvpnConfig, via *entry) (*openvpnExit, error) {
	p := ParseProfile([]byte(c.Config))
	if p.Host == "" {
		return nil, errors.New("the configuration has no remote")
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &openvpnExit{cancel: cancel, ready: make(chan struct{}), signal: newLostSignal(), small: via != nil && strings.HasPrefix(p.Proto, "udp")}
	var auth openvpn.ClientAuthenticationOptions
	if p.AuthUserPass {
		user, password := p.credentials(c.Username, c.Password)
		auth = openvpn.ClientAuthenticationOptions{Username: user, Password: password}
	}
	o := openvpn.ClientOptions{
		Context: ctx, Mode: openvpn.ModeTLS,
		Transport:   openvpn.ClientTransportOptions{Remotes: []openvpn.Remote{{Host: p.Host, Port: p.Port, Protocol: p.Proto}}, Protocol: p.Proto},
		DataChannel: openvpn.ClientDataChannelOptions{Cipher: p.Cipher, Ciphers: p.Ciphers, FallbackCipher: p.Cipher, Auth: p.Auth},
		TLS: openvpn.ClientTLSOptions{CertificateAuthority: openvpn.Material{Content: p.CA}, Certificate: openvpn.Material{Content: p.Cert},
			Key: openvpn.Material{Content: p.Key}, RemoteCertificateTLS: "server"},
		Authentication: auth,
		// The server's routes and DNS are not applied to this machine: only the
		// address it leases is used, for the stack inside this process.
		Pull:                  openvpn.ClientPullOptions{Enabled: true, RouteNoPull: true},
		Tunnel:                openvpn.ClientTunnelOptions{DevType: "tun"},
		Timing:                openvpn.ClientTimingOptions{PingInterval: 10 * time.Second, PingRestart: 30 * time.Second, TLSTimeout: openvpnReadyTimeout},
		OnTunnelConfiguration: e.configure,
		Logger:                logger.NOP(),
	}
	if via != nil {
		o.Transport.DialContext = via.dialTransport
	}
	if len(p.TLSCrypt) > 0 {
		o.TLS.Crypt = openvpn.Material{Content: p.TLSCrypt}
	}
	if len(p.TLSAuth) > 0 {
		o.TLS.Auth = openvpn.Material{Content: p.TLSAuth}
		o.KeyDirection = p.KeyDirection
	}
	o.DataChannel.AllowCompression = "no"
	if p.Compression != "" {
		o.DataChannel.AllowCompression = "asym"
	}
	client, err := openvpn.NewClient(o)
	if err != nil {
		cancel()
		return nil, err
	}
	e.client = client
	if err := client.Start(); err != nil {
		cancel()
		return nil, err
	}
	waitCtx, stop := context.WithTimeout(ctx, openvpnReadyTimeout)
	defer stop()
	if via != nil {
		// The client retries a server it cannot reach for the whole timeout;
		// an entry that is gone will not come back within it.
		go via.watch(waitCtx, stop)
	}
	if err := client.WaitReady(waitCtx); err != nil {
		e.close()
		return nil, viaFailure(via, openvpnFailure(err))
	}
	select {
	case <-e.ready:
	case <-waitCtx.Done():
		e.close()
		return nil, viaFailure(via, failure{reasonUnreachable, errors.New("the server pushed no address")})
	}
	go e.pump(ctx)
	return e, nil
}

// openvpnFailure maps a client error to a failure reason.
func openvpnFailure(err error) error {
	if errors.Is(err, openvpn.ErrAuthenticationFailed) || strings.Contains(strings.ToLower(err.Error()), "authentication failed") {
		return failure{reasonAuth, err}
	}
	return failure{reasonUnreachable, err}
}

// configure takes the address and DNS servers the server pushed.
func (e *openvpnExit) configure(ev openvpn.TunnelConfigurationEvent) error {
	c := ev.Configuration
	if len(c.LocalIPv4) == 0 {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	dns := c.DNS
	if len(dns) == 0 {
		dns = fallbackDNS
	}
	if e.stack != nil {
		return e.stack.readdress(c.LocalIPv4[0].Addr(), dns)
	}
	mtu := int(c.TunMTU)
	if mtu == 0 {
		mtu = 1500
	}
	if e.small && mtu > entryMTU {
		mtu = entryMTU
	}
	stack, err := newUserStack(c.LocalIPv4[0].Addr(), dns, mtu)
	if err != nil {
		return err
	}
	e.stack = stack
	close(e.ready)
	return nil
}

// pump moves packets between the tunnel and the stack until the exit closes.
func (e *openvpnExit) pump(ctx context.Context) {
	e.mu.Lock()
	s := e.stack
	e.mu.Unlock()
	go func() {
		buf := make([]byte, s.mtu)
		for {
			n, err := s.read(buf)
			if err != nil {
				return
			}
			_ = e.client.WriteDataPacket(buf[:n])
		}
	}()
	for {
		b, err := e.client.ReadDataPacketBuffer(ctx)
		if err != nil {
			// The client reconnects to its one remote by itself; it stops
			// reading only when it gave up (ping-restart exhausted, the server
			// pushed an exit), which is the server lost for good.
			if ctx.Err() == nil {
				e.signal.fire("openvpn_stopped")
			}
			return
		}
		_ = s.write(b.Bytes())
		b.Release()
	}
}

func (e *openvpnExit) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	e.mu.Lock()
	s := e.stack
	e.mu.Unlock()
	if s == nil {
		return nil, errors.New("the exit is not ready")
	}
	return s.dial(ctx, host, port)
}

func (e *openvpnExit) readyStack() (*userStack, error) {
	e.mu.Lock()
	s := e.stack
	e.mu.Unlock()
	if s == nil {
		return nil, errors.New("the exit is not ready")
	}
	return s, nil
}

func (e *openvpnExit) listenUDP() (net.PacketConn, error) {
	s, err := e.readyStack()
	if err != nil {
		return nil, err
	}
	return s.listenUDP()
}

func (e *openvpnExit) resolveDest(ctx context.Context, host string) (netip.Addr, error) {
	s, err := e.readyStack()
	if err != nil {
		return netip.Addr{}, err
	}
	return s.resolveDest(ctx, host)
}

func (e *openvpnExit) close() {
	e.cancel()
	_ = e.client.Close()
	e.mu.Lock()
	s := e.stack
	e.mu.Unlock()
	if s != nil {
		s.close()
	}
}
