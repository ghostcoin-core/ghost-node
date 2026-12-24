// Copyright 2026 The Ghost Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package eth

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/core/ghostpriv"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/eth/protocols/eth"
	"github.com/ethereum/go-ethereum/eth/protocols/snap"
	"github.com/ethereum/go-ethereum/p2p"
	"github.com/ethereum/go-ethereum/p2p/enode"
	"github.com/ethereum/go-ethereum/params/ghost"
)

func TestPeerBanTrackerStrikesExpiryAndBackoff(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	tracker := newPeerBanTracker(4, func() time.Time { return now })

	// First invalid signature records a strike without banning yet.
	if tracker.RecordInvalidSig("peer-a", "ip:203.0.113.7") {
		t.Fatal("first invalid signature unexpectedly triggered a ban")
	}
	if tracker.IsBanned("peer-a", "ip:203.0.113.7") {
		t.Fatal("peer banned after only one strike")
	}

	// Second invalid signature within the window bans both peer ID and subnet.
	if !tracker.RecordInvalidSig("peer-a", "ip:203.0.113.7") {
		t.Fatal("second invalid signature did not trigger a ban")
	}
	if !tracker.IsBanned("peer-a") {
		t.Fatal("peer ID not banned after repeated invalid signatures")
	}
	if !tracker.IsBanned("peer-new", "ip:203.0.113.7") {
		t.Fatal("different peer ID on banned subnet was not refused")
	}
	if tracker.IsBanned("peer-other", "ip:198.51.100.9") {
		t.Fatal("unrelated peer was falsely banned")
	}

	// Ban expires after peerBanDuration.
	now = now.Add(peerBanDuration - time.Second)
	if !tracker.IsBanned("peer-a") {
		t.Fatal("ban expired early")
	}
	now = now.Add(time.Second)
	if tracker.IsBanned("peer-a") || tracker.IsBanned("ip:203.0.113.7") {
		t.Fatal("ban did not expire at peerBanDuration")
	}

	// Repeat offense backs off to 2x duration.
	tracker.RecordInvalidSig("peer-a")
	if !tracker.RecordInvalidSig("peer-a") {
		t.Fatal("repeat offense did not trigger ban")
	}
	now = now.Add(peerBanDuration)
	if !tracker.IsBanned("peer-a") {
		t.Fatal("second ban did not back off beyond initial duration")
	}
	now = now.Add(peerBanDuration)
	if tracker.IsBanned("peer-a") {
		t.Fatal("second ban did not expire after 2x duration")
	}

	// A single strike outside peerBanWindow resets before counting again.
	tracker.RecordInvalidSig("peer-b")
	now = now.Add(peerBanWindow + time.Second)
	if tracker.RecordInvalidSig("peer-b") {
		t.Fatal("stale strike outside peerBanWindow triggered a ban")
	}
}

func TestRepeatedInvalidSignaturesBanPeerInHandler(t *testing.T) {
	s := newSigcheckHandler(t)
	var (
		mu  sync.Mutex
		now = time.Unix(1_700_000_000, 0)
	)
	s.handler.peerBans = newPeerBanTracker(16, func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})

	// Strike 1: peer sends an invalid signature -> dropped, not yet banned.
	liar1, _ := s.connect(t, 0x41)
	bad1 := s.accountTx(t, 1, 2, true)
	s.broadcast(t, liar1, bad1)
	if s.handler.peerBans.IsBanned(liar1.ID()) {
		t.Fatal("peer banned after first invalid signature")
	}
	s.handler.peers.unregisterPeer(liar1.ID())

	// Strike 2: same peer reconnects and sends another invalid signature -> banned.
	liar2, _ := s.connect(t, 0x41)
	bad2 := s.accountTx(t, 1, 3, true)
	s.broadcast(t, liar2, bad2)
	if !s.handler.peerBans.IsBanned(liar2.ID()) {
		t.Fatal("peer not banned after repeated invalid signatures")
	}
	s.handler.peers.unregisterPeer(liar2.ID())

	// Reconnecting through runEthPeer is refused immediately before handshake.
	pipe, remote := p2p.MsgPipe()
	defer pipe.Close()
	defer remote.Close()
	reconnect := eth.NewPeer(eth.ETH68, p2p.NewPeerPipe(enode.ID{0x41}, "", nil, pipe), pipe, s.pool)
	defer reconnect.Close()
	if err := s.handler.runEthPeer(reconnect, func(*eth.Peer) error { return nil }); !errors.Is(err, p2p.DiscUselessPeer) {
		t.Fatalf("banned peer runEthPeer returned %v, want %v", err, p2p.DiscUselessPeer)
	}

	// After the timed ban expires, the peer is no longer banned.
	mu.Lock()
	now = now.Add(peerBanDuration)
	mu.Unlock()
	if s.handler.peerBans.IsBanned(reconnect.ID()) {
		t.Fatal("peer still banned after ban duration elapsed")
	}
}

func TestProofFailLimitBansPeerInHandler(t *testing.T) {
	stub := new(countingStub)
	defer ghostpriv.SetVerifier(stub)()
	s := newProofcheckHandler(t)
	var (
		mu  sync.Mutex
		now = time.Unix(1_700_000_000, 0)
	)
	s.handler.peerBans = newPeerBanTracker(16, func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})

	peer, _ := s.connect(t, 0x52)
	for i := 0; i < int(ghost.ProofFailLimit); i++ {
		bad := s.proofTx(t, handlerProofSeeds[i], 0, handlerProofPolicy, byte(i+1), false, 0)
		s.broadcast(t, peer, bad)
	}
	if !s.handler.peerBans.IsBanned(peer.ID()) {
		t.Fatal("peer not banned after reaching ProofFailLimit")
	}
	s.handler.peers.unregisterPeer(peer.ID())

	pipe, remote := p2p.MsgPipe()
	defer pipe.Close()
	defer remote.Close()
	reconnect := eth.NewPeer(eth.ETH68, p2p.NewPeerPipe(enode.ID{0x52}, "", nil, pipe), pipe, s.pool)
	defer reconnect.Close()
	if err := s.handler.runEthPeer(reconnect, func(*eth.Peer) error { return nil }); !errors.Is(err, p2p.DiscUselessPeer) {
		t.Fatalf("banned proof peer runEthPeer returned %v, want %v", err, p2p.DiscUselessPeer)
	}
}

func TestMixedBatchProofDropStillBansPeer(t *testing.T) {
	stub := new(countingStub)
	defer ghostpriv.SetVerifier(stub)()
	s := newProofcheckHandler(t)
	s.handler.peerBans = newPeerBanTracker(16, func() time.Time { return time.Unix(1_700_000_000, 0) })

	peer, _ := s.connect(t, 0x53)
	// First ProofFailLimit-1 failed proofs leave the peer unbanned.
	for i := 0; i < int(ghost.ProofFailLimit)-1; i++ {
		bad := s.proofTx(t, handlerProofSeeds[i], 0, handlerProofPolicy, byte(i+1), false, 0)
		s.handler.addTxsFromPeer(peer.ID(), []*types.Transaction{bad})
	}
	if s.handler.peerBans.IsBanned(peer.ID()) {
		t.Fatal("peer banned before reaching ProofFailLimit")
	}

	// Final batch combines an invalid signature (strike 1) with the final failed proof:
	// the failed-proof threshold must still impose an immediate timed ban.
	lastProof := s.proofTx(t, handlerProofSeeds[int(ghost.ProofFailLimit)-1], 0, handlerProofPolicy, 9, false, 0)
	badSig := s.accountTx(t, 0x44, 0, true)
	s.handler.addTxsFromPeer(peer.ID(), []*types.Transaction{badSig, lastProof})
	if !s.handler.peerBans.IsBanned(peer.ID()) {
		t.Fatal("mixed batch with invalid signature suppressed immediate proof-drop ban")
	}
}

func TestBannedPeerLeavesNoStaleSnapRegistration(t *testing.T) {
	s := newSigcheckHandler(t)
	s.handler.peerBans = newPeerBanTracker(16, func() time.Time { return time.Unix(1_700_000_000, 0) })

	id := enode.ID{0x61}
	caps := []p2p.Cap{{Name: eth.ProtocolName, Version: eth.ETH68}, {Name: snap.ProtocolName, Version: snap.SNAP1}}

	// Snap registers first, then banned eth pairs and rejects cleanly before handshake.
	p1, r1 := p2p.MsgPipe()
	defer p1.Close()
	defer r1.Close()
	snapPeer := snap.NewPeer(snap.SNAP1, p2p.NewPeerPipe(id, "", caps, p1), p1)
	defer snapPeer.Close()
	if err := s.handler.peers.registerSnapExtension(snapPeer); err != nil {
		t.Fatalf("registerSnapExtension failed: %v", err)
	}
	s.handler.peerBans.RecordProofDrop(snapPeer.ID())

	p2, r2 := p2p.MsgPipe()
	defer p2.Close()
	defer r2.Close()
	ethPeer := eth.NewPeer(eth.ETH68, p2p.NewPeerPipe(id, "", caps, p2), p2, s.pool)
	defer ethPeer.Close()
	if err := s.handler.runEthPeer(ethPeer, func(*eth.Peer) error { return nil }); !errors.Is(err, p2p.DiscUselessPeer) {
		t.Fatalf("runEthPeer returned %v, want %v", err, p2p.DiscUselessPeer)
	}
	s.handler.peers.lock.RLock()
	_, leakedPend := s.handler.peers.snapPend[ethPeer.ID()]
	_, leakedWait := s.handler.peers.snapWait[ethPeer.ID()]
	s.handler.peers.lock.RUnlock()
	if leakedPend || leakedWait {
		t.Fatalf("banned peer left stale snap state: snapPend=%v snapWait=%v", leakedPend, leakedWait)
	}

	// Reverse order: eth waits first, then snap pairs concurrently and eth rejects cleanly.
	p3, r3 := p2p.MsgPipe()
	defer p3.Close()
	defer r3.Close()
	ethPeer2 := eth.NewPeer(eth.ETH68, p2p.NewPeerPipe(id, "", caps, p3), p3, s.pool)
	defer ethPeer2.Close()
	p4, r4 := p2p.MsgPipe()
	defer p4.Close()
	defer r4.Close()
	snapPeer2 := snap.NewPeer(snap.SNAP1, p2p.NewPeerPipe(id, "", caps, p4), p4)
	defer snapPeer2.Close()

	ethDone := make(chan error, 1)
	go func() {
		ethDone <- s.handler.runEthPeer(ethPeer2, func(*eth.Peer) error { return nil })
	}()
	if err := s.handler.runSnapExtension(snapPeer2, func(*snap.Peer) error { return nil }); err != nil {
		t.Fatalf("runSnapExtension returned unexpected error: %v", err)
	}
	if err := <-ethDone; !errors.Is(err, p2p.DiscUselessPeer) {
		t.Fatalf("reverse-order runEthPeer returned %v, want %v", err, p2p.DiscUselessPeer)
	}
	s.handler.peers.lock.RLock()
	_, leakedPend = s.handler.peers.snapPend[ethPeer2.ID()]
	_, leakedWait = s.handler.peers.snapWait[ethPeer2.ID()]
	s.handler.peers.lock.RUnlock()
	if leakedPend || leakedWait {
		t.Fatalf("reverse-order banned peer left stale snap state: snapPend=%v snapWait=%v", leakedPend, leakedWait)
	}
}
