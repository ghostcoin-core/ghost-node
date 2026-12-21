// Copyright 2026 The Ghost Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/ethereum/go-ethereum/install/internal/approval"
)

// Never accept a replacement authority from the download. Enrollment updates
// this reviewed constant together with update_root in the installer.
const updateRoot = "UNCONFIGURED"

type candidate struct {
	build                    uint64
	manifest, archive, setup [sha256.Size]byte
	key                      ed25519.PublicKey
}

// Use the Unix installer as signed data only. Its exact bytes bind the online
// signing key and every permitted file to the same, time-limited approval.
func (s *setup) candidate() (*candidate, error) {
	base := s.releaseURL + "/install.sh"
	script, err := s.download(base, 1<<20)
	if err != nil {
		return nil, err
	}
	sig, err := s.download(base+".sig", ed25519.SignatureSize)
	if err != nil {
		return nil, err
	}
	offline, err := s.download(base+".root.sig", approval.SignatureSize)
	if err != nil {
		return nil, err
	}
	pemKey, err := approval.Check(s.authority, script, sig, offline, nil, s.now())
	if err != nil {
		return nil, err
	}
	key, err := approval.ParseKey(pemKey)
	if err != nil {
		return nil, err
	}
	c := &candidate{key: key, manifest: sha256.Sum256(script)}
	if s.expected != "" && fmt.Sprintf("%x", c.manifest) != s.expected {
		return nil, errors.New("the approved release changed during setup handoff")
	}
	raw, err := approval.Field(script, "release_build")
	if err != nil {
		return nil, err
	}
	build, ok := parseReleaseBuild([]byte(raw))
	if !ok || build == 0 {
		return nil, errors.New("missing positive release build")
	}
	c.build = build
	for field, dst := range map[string]*[32]byte{"windows_archive_": &c.archive, "windows_setup_": &c.setup} {
		value, err := approval.Field(script, field+s.arch)
		if err != nil {
			return nil, err
		}
		if n, err := hex.Decode(dst[:], []byte(value)); err != nil || n != len(dst) || *dst == [32]byte{} {
			return nil, fmt.Errorf("no approved hash for %s%s", field, s.arch)
		}
	}
	if err := s.checkFloor(c); err != nil {
		return nil, err
	}
	return c, nil
}

func (s *setup) verifiedAsset(c *candidate, name string, hash [32]byte, limit int64) ([]byte, error) {
	u := s.releaseURL + "/" + name
	data, err := s.download(u, limit)
	if err != nil {
		return nil, err
	}
	sig, err := s.download(u+".sig", ed25519.SignatureSize)
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("the signature of %s is not a %d-byte ed25519 signature", name, ed25519.SignatureSize)
	}
	if !ed25519.Verify(c.key, data, sig) {
		return nil, fmt.Errorf("the signature of %s does not match the release key", name)
	}
	if len(data) == 0 || sha256.Sum256(data) != hash {
		return nil, fmt.Errorf("%s does not match the approved release hash", name)
	}
	return data, nil
}

func (s *setup) floorPath() string { return filepath.Join(s.home, "update-approval") }

// Read the single-file floor before replacing any executable. A missing
// receipt on an existing installation cannot be distinguished from a lost
// floor, so recovery requires a trusted local copy. A stale build mirror is
// safe after interruption because the receipt is committed first.
func (s *setup) checkFloor(c *candidate) error {
	receipt, err := os.ReadFile(s.floorPath())
	if errors.Is(err, os.ErrNotExist) {
		for _, path := range []string{s.buildPath(), s.versionPath(), s.gethPath(), s.configPath(), s.setupPath()} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return errors.New("missing installed release approval; refusing to downgrade")
			}
		}
		return nil
	}
	if err != nil {
		return err
	}
	fields := strings.Split(strings.TrimSuffix(string(receipt), "\n"), " ")
	if len(fields) != 3 || fields[2] != s.authority {
		return errors.New("unreadable release approval or changed update authority")
	}
	build, ok := parseReleaseBuild([]byte(fields[0]))
	digest, err := hex.DecodeString(fields[1])
	if !ok || build == 0 || len(fields[0]) > 9 || err != nil || len(digest) != 32 || string(receipt) != fmt.Sprintf("%d %x %s\n", build, digest, s.authority) {
		return errors.New("damaged installed release approval")
	}
	mirror, err := os.ReadFile(s.buildPath())
	if err == nil {
		n, ok := parseReleaseBuild(mirror)
		if !ok || n == 0 || n > build || string(mirror) != fmt.Sprintf("%d\n", n) {
			return errors.New("damaged or newer release-build file; refusing to downgrade")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if c.build < build || c.build == build && !bytes.Equal(digest, c.manifest[:]) {
		return fmt.Errorf("build %d is older than or conflicts with accepted build %d; refusing to downgrade", c.build, build)
	}
	return nil
}

// Reserve the high-water mark before handoff, stopping a node, or
// installing binaries. A failed activation can retry the exact approval.
func (s *setup) reserve(c *candidate) error {
	if err := os.MkdirAll(s.home, 0700); err != nil {
		return err
	}
	data := fmt.Sprintf("%d %x %s\n", c.build, c.manifest, s.authority)
	if err := writeFileAtomic(s.floorPath(), []byte(data)); err != nil {
		return err
	}
	return writeFileAtomic(s.buildPath(), []byte(fmt.Sprintf("%d\n", c.build)))
}

func (s *setup) recordReleaseState(rel *release) error {
	if err := s.reserve(rel.candidate); err != nil {
		return fmt.Errorf("cannot reserve release: %w", err)
	}
	return writeFileAtomic(s.versionPath(), []byte(rel.version.String()+"\n"))
}

func (s *setup) checkVersion(rel *release) error {
	if cur, ok := s.installedVersion(); ok && compareSemver(rel.version, cur) < 0 {
		return fmt.Errorf("the downloaded %s (%s) is older than the installed version (%s); refusing to downgrade", gethExeName, rel.version, cur)
	}
	return nil
}

const handoffName = "GHOST_EXPECTED_APPROVAL"

func runSuccessor(exe, expected string, args ...string) ([]byte, error) {
	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(), handoffName+"="+expected)
	return cmd.CombinedOutput()
}

// A running Windows executable can be locked. Use an immutable, distinct
// name for a successor and switch the existing login entry after validation.
// Preserve an opt-out instead of creating a new login entry on update.
func (s *setup) saveSetup(c *candidate, data []byte) error {
	dst := filepath.Join(s.home, setupExeName)
	if sum, err := fileSum(dst); err == nil && sum != c.setup || s.expected != "" {
		dst = filepath.Join(s.home, fmt.Sprintf("ghost-setup-%x.exe", c.setup))
	}
	s.installer = dst
	if sum, err := fileSum(dst); err == nil && sum == c.setup {
		return nil
	}
	if err := writeFileAtomic(dst, data); err != nil {
		return fmt.Errorf("could not save the signed setup: %w", err)
	}
	if sum, err := fileSum(dst); err != nil || sum != c.setup {
		return errors.New("installed setup hash differs from the approved release")
	}
	return nil
}

// Do not let an old setup apply an update using its own configuration
// logic. The newly signed setup rechecks the same release under the lock.
// In particular the handoff is a constraint, never an authorization.
func (s *setup) prepareSetup(rel *release) (bool, error) {
	sum, err := fileSum(s.self)
	if err != nil {
		return false, err
	}
	if sum == rel.setup {
		return false, nil
	}
	if s.expected != "" {
		return false, errors.New("incorrect setup in release handoff")
	}
	if err := s.reserve(rel.candidate); err != nil {
		return false, err
	}
	if err := s.saveSetup(rel.candidate, rel.setupData); err != nil {
		return false, err
	}
	s.next = fmt.Sprintf("%x", rel.manifest)
	return true, nil
}

func (s *setup) activateSetup(rel *release) error {
	if err := s.saveSetup(rel.candidate, rel.setupData); err != nil {
		return err
	}
	if _, enabled, err := s.runKey.Get(updateValueName); err != nil {
		return err
	} else if enabled {
		return s.runKey.Set(updateValueName, s.updateCmd())
	}
	return nil
}
