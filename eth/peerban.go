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
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common/lru"
)

const (
	// peerBanSigStrikes is the number of invalid-signature drops within
	// peerBanWindow that triggers a timed ban for a peer or its subnet.
	peerBanSigStrikes = 2

	// peerBanWindow bounds how long prior invalid-signature strikes are
	// remembered before resetting.
	peerBanWindow = 10 * time.Minute

	// peerBanDuration is the initial timed ban for repeated invalid
	// signatures or hitting the failed-proof limit.
	peerBanDuration = 15 * time.Minute

	// peerBanMaxDuration caps exponential backoff on repeated bans.
	peerBanMaxDuration = 1 * time.Hour
)

type peerBanEntry struct {
	strikes     int
	lastStrike  time.Time
	bans        int
	bannedUntil time.Time
}

// peerBanTracker tracks invalid-signature strikes and timed bans for P2P
// peers (by peer ID and non-loopback network subnet) in a bounded LRU so
// malicious peers cannot force unbounded memory growth.
type peerBanTracker struct {
	mu      sync.Mutex
	now     func() time.Time
	entries lru.BasicLRU[string, *peerBanEntry]
}

func newPeerBanTracker(size int, now func() time.Time) *peerBanTracker {
	if now == nil {
		now = time.Now
	}
	return &peerBanTracker{
		now:     now,
		entries: lru.NewBasicLRU[string, *peerBanEntry](size),
	}
}

// IsBanned reports whether any of the non-empty keys is currently under an
// active timed ban.
func (b *peerBanTracker) IsBanned(keys ...string) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for _, key := range keys {
		if key == "" {
			continue
		}
		entry, ok := b.entries.Get(key)
		if !ok {
			continue
		}
		if now.Before(entry.bannedUntil) {
			return true
		}
	}
	return false
}

// RecordInvalidSig records an invalid-signature drop for each non-empty key
// and returns true if any key reached the timed-ban threshold.
func (b *peerBanTracker) RecordInvalidSig(keys ...string) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	banned := false
	for _, key := range keys {
		if key == "" {
			continue
		}
		entry := b.entryLocked(key)
		if !entry.lastStrike.IsZero() && now.Sub(entry.lastStrike) > peerBanWindow && !now.Before(entry.bannedUntil) {
			entry.strikes = 0
		}
		entry.strikes++
		entry.lastStrike = now
		if entry.strikes >= peerBanSigStrikes {
			b.applyBanLocked(entry, now)
			banned = true
		}
	}
	return banned
}

// RecordProofDrop places an immediate timed ban on each non-empty key after a
// peer hits the failed-proof drop limit.
func (b *peerBanTracker) RecordProofDrop(keys ...string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	for _, key := range keys {
		if key == "" {
			continue
		}
		entry := b.entryLocked(key)
		entry.lastStrike = now
		b.applyBanLocked(entry, now)
	}
}

func (b *peerBanTracker) entryLocked(key string) *peerBanEntry {
	entry, ok := b.entries.Get(key)
	if !ok {
		entry = &peerBanEntry{}
		b.entries.Add(key, entry)
	}
	return entry
}

func (b *peerBanTracker) applyBanLocked(entry *peerBanEntry, now time.Time) {
	dur := peerBanDuration
	for i := 0; i < entry.bans && dur < peerBanMaxDuration; i++ {
		dur *= 2
	}
	if dur > peerBanMaxDuration {
		dur = peerBanMaxDuration
	}
	entry.bans++
	entry.strikes = 0
	until := now.Add(dur)
	if until.After(entry.bannedUntil) {
		entry.bannedUntil = until
	}
}
