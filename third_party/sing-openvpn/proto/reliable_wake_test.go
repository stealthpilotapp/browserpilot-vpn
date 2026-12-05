// Copyright (C) 2026 The BrowserPilot Authors
// SPDX-License-Identifier: GPL-3.0-or-later

package proto

import (
	"testing"
	"time"
)

func newTestPacket(id PacketID) func([]PacketID) (*Packet, error) {
	return func(acks []PacketID) (*Packet, error) {
		return &Packet{Opcode: OpcodeControlV1, ID: id, AcknowledgmentIDs: acks}, nil
	}
}

func drained(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// An idle state has nothing to wake for; a new packet is ready at once and
// signals; once sent it is due again at the retransmission deadline; its
// acknowledgment removes it and leaves only the incoming id to answer.
func TestNextWakeupFollowsTheReliableState(t *testing.T) {
	s := NewOutgoingReliableState()
	now := time.Now()
	if _, ok := s.NextWakeup(now); ok {
		t.Fatal("idle state reports work")
	}
	if drained(s.Wake()) {
		t.Fatal("idle state signalled")
	}
	if _, err := s.InsertOutgoingPacket(MaximumAcknowledgmentsPerPacket, newTestPacket(1)); err != nil {
		t.Fatal(err)
	}
	if !drained(s.Wake()) {
		t.Fatal("insert did not signal")
	}
	if wait, ok := s.NextWakeup(now); !ok || wait != 0 {
		t.Fatalf("new packet: wait %v ok %v, want 0 true", wait, ok)
	}
	if n := len(s.PacketsReadyToSend(now)); n != 1 {
		t.Fatalf("ready %d, want 1", n)
	}
	wait, ok := s.NextWakeup(now)
	if !ok || wait <= 0 || wait > InitialRetransmissionTimeout {
		t.Fatalf("after send: wait %v ok %v, want (0, %v]", wait, ok, InitialRetransmissionTimeout)
	}
	if n := len(s.PacketsReadyToSend(now.Add(wait - time.Millisecond))); n != 0 {
		t.Fatalf("before deadline: ready %d, want 0", n)
	}
	if n := len(s.PacketsReadyToSend(now.Add(wait))); n != 1 {
		t.Fatalf("at deadline: ready %d, want 1", n)
	}
	// The peer acknowledges packet 1 with its own control packet 7.
	s.OnIncomingPacket(&Packet{Opcode: OpcodeControlV1, ID: 7, AcknowledgmentIDs: []PacketID{1}})
	if !drained(s.Wake()) {
		t.Fatal("incoming packet did not signal")
	}
	if s.HasInFlightPackets() {
		t.Fatal("acknowledged packet still in flight")
	}
	if wait, ok := s.NextWakeup(now); !ok || wait != 0 {
		t.Fatalf("pending ack: wait %v ok %v, want 0 true", wait, ok)
	}
	ids := s.TakeAcknowledgmentIDs(AcknowledgmentSetCapacity)
	if len(ids) != 1 || ids[0] != 7 {
		t.Fatalf("acks %v, want [7]", ids)
	}
	if _, ok := s.NextWakeup(now); ok {
		t.Fatal("answered state reports work")
	}
	// A dedicated ack that failed to reach the link returns its ids: work again.
	s.ReturnAcknowledgmentIDs(ids)
	if !drained(s.Wake()) {
		t.Fatal("returned acks did not signal")
	}
	if wait, ok := s.NextWakeup(now); !ok || wait != 0 {
		t.Fatalf("returned acks: wait %v ok %v, want 0 true", wait, ok)
	}
}

// Three acknowledgments of later packets bring a packet forward (fast
// retransmit): the wakeup is immediate although its deadline is not due.
func TestNextWakeupFastRetransmit(t *testing.T) {
	s := NewOutgoingReliableState()
	now := time.Now()
	for id := PacketID(1); id <= 4; id++ {
		if _, err := s.InsertOutgoingPacket(0, newTestPacket(id)); err != nil {
			t.Fatal(err)
		}
	}
	s.PacketsReadyToSend(now)
	drained(s.Wake())
	for _, id := range []PacketID{2, 3, 4} {
		s.OnIncomingPacket(&Packet{Opcode: OpcodeAcknowledgmentV1, AcknowledgmentIDs: []PacketID{id}})
	}
	if wait, ok := s.NextWakeup(now); !ok || wait != 0 {
		t.Fatalf("fast retransmit: wait %v ok %v, want 0 true", wait, ok)
	}
	ready := s.PacketsReadyToSend(now)
	if len(ready) != 1 || ready[0].ID != 1 {
		t.Fatalf("ready %v, want packet 1", ready)
	}
}
