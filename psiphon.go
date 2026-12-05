// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
)

// psiphonEstablishTimeout bounds how long a Psiphon exit may take to connect to
// its one server.
const psiphonEstablishTimeout = 30 * time.Second

type psiphonConfig struct {
	ServerEntry string `json:"serverEntry"`
}

// noticeSink drops Psiphon's notices: they are global to the process, so
// they cannot say which exit they are about.
type noticeSink struct{}

func (noticeSink) Write(b []byte) (int, error) { return len(b), nil }

var psiphonStore struct {
	sync.Mutex
	opened bool
}

// psiphonSettings is the configuration of the exit that is pinned to
// serverEntry ("" for the datastore alone). The remote server list and the
// server entries reporter are off: an exit connects to its one server and to
// no other, which is what keeps a dropped tunnel from leaving through another
// address. With via, every socket of the Psiphon controller (TCP and QUIC, tactics,
// names) goes through the entry; the tunnel protocols that would not (in-proxy
// and refraction networking, whose sockets belong to other libraries) are left
// out.
func psiphonSettings(dataDir, serverEntry string, migrate bool, via *entry) (*psiphon.Config, error) {
	config, err := psiphon.LoadConfig([]byte(psiphonBaseConfig))
	if err != nil {
		return nil, err
	}
	config.DataRootDirectory = dataDir
	config.DisableLocalSocksProxy = true
	config.DisableLocalHTTPProxy = true
	config.TargetServerEntry = serverEntry
	config.DisableRemoteServerListFetcher = true
	config.DisableDSLFetcher = true
	off := true
	config.DisableServerEntriesReporter = &off
	config.NetworkID = "WIRED"
	timeout := int(psiphonEstablishTimeout / time.Second)
	config.EstablishTunnelTimeoutSeconds = &timeout
	if via != nil {
		config.Entry = &psiphon.Entry{
			DialTCP: func(ctx context.Context, addr string) (net.Conn, error) {
				return via.DialContext(ctx, "tcp", addr)
			},
			ListenPacket: via.ListenPacket,
			LookupIP:     via.LookupIP,
		}
		config.LimitTunnelProtocols = entryTunnelProtocols()
	}
	if err := config.Commit(migrate); err != nil {
		return nil, err
	}
	return config, nil
}

// entryTunnelProtocols are the protocols a controller behind an entry may
// use: the ones it uses by default, minus those that dial with sockets of
// their own.
func entryTunnelProtocols() []string {
	var out []string
	for _, p := range protocol.SupportedTunnelProtocols {
		if common.Contains(protocol.DefaultDisabledTunnelProtocols, p) || common.Contains(protocol.DisabledTunnelProtocols, p) ||
			protocol.TunnelProtocolUsesInproxy(p) || protocol.TunnelProtocolUsesRefractionNetworking(p) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// openPsiphonStore opens the datastore every Psiphon controller of the
// process shares, on the first Psiphon exit.
func openPsiphonStore(dataDir string) error {
	psiphonStore.Lock()
	defer psiphonStore.Unlock()
	if psiphonStore.opened {
		return nil
	}
	if dataDir == "" {
		return errors.New("no --data folder for Psiphon")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	if err := psiphon.SetNoticeWriter(noticeSink{}); err != nil {
		return err
	}
	config, err := psiphonSettings(dataDir, "", true, nil)
	if err != nil {
		return err
	}
	if err := psiphon.OpenDataStore(config); err != nil {
		return err
	}
	psiphonStore.opened = true
	return nil
}

func closePsiphonStore() {
	psiphonStore.Lock()
	defer psiphonStore.Unlock()
	if psiphonStore.opened {
		psiphon.CloseDataStore()
		psiphonStore.opened = false
	}
}

type psiphonExit struct {
	controller *psiphon.Controller
	cancel     context.CancelFunc
	done       chan struct{}
	signal     *lostSignal
	mu         sync.Mutex
	// When the tunnel to the entry went missing, zero while it is up.
	missingSince time.Time
}

func (e *psiphonExit) lost() *lostSignal { return e.signal }

// tunnelState follows the controller's own reconnecting to the one entry: a
// tunnel that is back within its establish timeout is the same exit and says
// nothing; one that stays missing longer is the entry lost for good.
func (e *psiphonExit) tunnelState(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "no active tunnels") {
		e.missingSince = time.Time{}
		return
	}
	if e.missingSince.IsZero() {
		e.missingSince = time.Now()
	} else if time.Since(e.missingSince) > psiphonEstablishTimeout {
		e.signal.fire("psiphon_tunnel_lost")
	}
}

// startPsiphon pins an exit to one server entry and waits until the tunnel
// to it carries a TLS handshake with `target`; with `via` it reaches the
// server through that entry.
func startPsiphon(dataDir string, c psiphonConfig, target string, via *entry) (*psiphonExit, error) {
	serverEntry := strings.TrimSpace(c.ServerEntry)
	if serverEntry == "" {
		return nil, errors.New("no server entry")
	}
	if target == "" {
		return nil, errNoProbe
	}
	if err := openPsiphonStore(dataDir); err != nil {
		return nil, err
	}
	config, err := psiphonSettings(dataDir, serverEntry, false, via)
	if err != nil {
		return nil, fmt.Errorf("the server entry is not usable: %w", err)
	}
	controller, err := psiphon.NewController(config)
	if err != nil {
		return nil, fmt.Errorf("the server entry is not usable: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &psiphonExit{controller: controller, cancel: cancel, done: make(chan struct{}), signal: newLostSignal()}
	go func() {
		defer close(e.done)
		controller.Run(ctx)
		if ctx.Err() == nil {
			e.signal.fire("psiphon_stopped")
		}
	}()
	deadline := time.Now().Add(psiphonEstablishTimeout)
	connected := false
	var last error
	for time.Now().Before(deadline) {
		last = probe(e, target)
		if last == nil {
			return e, nil
		}
		if via != nil && via.faulted() != nil {
			e.close()
			return nil, viaFailure(via, nil)
		}
		connected = connected || !strings.Contains(last.Error(), "no active tunnels")
		time.Sleep(500 * time.Millisecond)
	}
	e.close()
	if connected {
		return nil, failure{reasonNoAnswer, last}
	}
	return nil, failure{reasonUnreachable, errors.New("the Psiphon server did not accept the tunnel in time")}
}

// dial goes through the controller, which resolves names on the server's side.
func (e *psiphonExit) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	got := make(chan result, 1)
	go func() {
		conn, err := e.controller.Dial(net.JoinHostPort(host, strconv.Itoa(port)), nil)
		got <- result{conn, err}
	}()
	select {
	case r := <-got:
		e.tunnelState(r.err)
		return r.conn, r.err
	case <-ctx.Done():
		// The controller has no context: a connection that arrives late is closed.
		go func() {
			if r := <-got; r.conn != nil {
				_ = r.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

func (e *psiphonExit) close() {
	e.cancel()
	select {
	case <-e.done:
	case <-time.After(5 * time.Second):
	}
}
