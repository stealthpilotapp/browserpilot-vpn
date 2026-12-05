// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

// Outgoing TCP connections of the userspace stack are opened the way macOS
// opens them.

package main

import (
	"encoding/binary"
	"sync"
	"time"
)

const (
	tcpFlagSYN = 0x02
	tcpFlagACK = 0x10
	tcpFlagECE = 0x40
	tcpFlagCWR = 0x80
	// macOS's SYN options are 23 bytes and one byte of padding.
	macSYNOptions  = 24
	macWindowScale = 6
)

type macSYN struct {
	mu   sync.Mutex
	seen map[synKey]time.Time
}

// The first SYN of a connection, told from its retransmissions.
type synKey struct {
	source, destination string
	port                uint16
	sequence            uint32
}

func newMacSYN() *macSYN {
	return &macSYN{seen: map[synKey]time.Time{}}
}

// shape rewrites an outgoing SYN in place and returns the packet's new size;
// any other packet, or one it cannot read, is left as it is.
func (d *macSYN) shape(packet []byte, size int) int {
	if size < 1 {
		return size
	}
	var header int
	switch packet[0] >> 4 {
	case 4:
		header = int(packet[0]&0x0f) * 4
		if size < header || header < 20 || packet[9] != 6 {
			return size
		}
	case 6:
		// gVisor puts no extension header before TCP.
		header = 40
		if size < header || packet[6] != 6 {
			return size
		}
	default:
		return size
	}
	tcp := packet[header:size]
	if len(tcp) < 20 || tcp[13]&(tcpFlagSYN|tcpFlagACK) != tcpFlagSYN {
		return size
	}
	offset := int(tcp[12]>>4) * 4
	// A SYN with data or without the options macOS sends is not shaped.
	if offset != len(tcp) || offset < 20 {
		return size
	}
	mss, timestamps, ok := synOptions(tcp[20:offset])
	if !ok || len(packet) < header+20+macSYNOptions {
		return size
	}
	options := tcp[20 : 20+macSYNOptions]
	copy(options, []byte{2, 4, byte(mss >> 8), byte(mss), 1, 3, 3, macWindowScale, 1, 1, 8, 10})
	copy(options[12:20], timestamps)
	copy(options[20:], []byte{4, 2, 0, 0})
	tcp = packet[header : header+20+macSYNOptions]
	tcp[12] = byte(20+macSYNOptions) / 4 << 4
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	tcp[13] = tcpFlagSYN
	if d.first(packet, header, tcp) {
		tcp[13] |= tcpFlagECE | tcpFlagCWR
	}
	total := header + len(tcp)
	var pseudo []byte
	if header == 40 {
		binary.BigEndian.PutUint16(packet[4:6], uint16(len(tcp)))
		pseudo = append(append([]byte{}, packet[8:40]...), 0, 0, byte(len(tcp)>>8), byte(len(tcp)), 0, 0, 0, 6)
	} else {
		binary.BigEndian.PutUint16(packet[2:4], uint16(total))
		// This gVisor sets DF on data segments but not on handshake ones.
		packet[4], packet[5], packet[6], packet[7] = 0, 0, 0x40, 0
		packet[10], packet[11] = 0, 0
		binary.BigEndian.PutUint16(packet[10:12], checksum(packet[:header]))
		pseudo = append(append([]byte{}, packet[12:20]...), 0, 6, byte(len(tcp)>>8), byte(len(tcp)))
	}
	tcp[16], tcp[17] = 0, 0
	binary.BigEndian.PutUint16(tcp[16:18], checksum(append(pseudo, tcp...)))
	return total
}

// synOptions reads the MSS and the timestamps (value and echo) of a SYN; a
// SYN without both is left to the stack.
func synOptions(options []byte) (uint16, []byte, bool) {
	var mss uint16
	var timestamps []byte
	for i := 0; i < len(options); {
		switch kind := options[i]; kind {
		case 0:
			i = len(options)
			continue
		case 1:
			i++
			continue
		}
		if i+1 >= len(options) || options[i+1] < 2 || i+int(options[i+1]) > len(options) {
			return 0, nil, false
		}
		length := int(options[i+1])
		switch {
		case options[i] == 2 && length == 4:
			mss = binary.BigEndian.Uint16(options[i+2 : i+4])
		case options[i] == 8 && length == 10:
			timestamps = append([]byte{}, options[i+2:i+10]...)
		}
		i += length
	}
	return mss, timestamps, mss != 0 && timestamps != nil
}

func (d *macSYN) first(packet []byte, header int, tcp []byte) bool {
	key := synKey{port: binary.BigEndian.Uint16(tcp[0:2]), sequence: binary.BigEndian.Uint32(tcp[4:8])}
	if header == 40 {
		key.source, key.destination = string(packet[8:24]), string(packet[24:40])
	} else {
		key.source, key.destination = string(packet[12:16]), string(packet[16:20])
	}
	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	// macOS stops retransmitting a SYN within about a minute.
	if len(d.seen) > 1024 {
		for k, at := range d.seen {
			if now.Sub(at) > 2*time.Minute {
				delete(d.seen, k)
			}
		}
	}
	if _, retransmitted := d.seen[key]; retransmitted {
		return false
	}
	d.seen[key] = now
	return true
}

func checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}
