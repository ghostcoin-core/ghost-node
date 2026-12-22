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
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/install/internal/approval"
	"github.com/ethereum/go-ethereum/install/internal/releasearchive"
	"github.com/ethereum/go-ethereum/install/recovery/internal/local"
)

const (
	maxScript = 1 << 20
	maxAsset  = 256 << 20
	releases  = "https://github.com/ghostcoin-core/ghost-node/releases/"
)

var (
	releaseTag = regexp.MustCompile("^v(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})\\.(0|[1-9][0-9]{0,2})$")
	revision   = regexp.MustCompile("^[0-9a-f]{40}$")
)

func buildNumber(tag string) int {
	groups := releaseTag.FindStringSubmatch(tag)
	if groups == nil {
		return 0
	}
	result := 0
	for _, part := range groups[1:] {
		n, _ := strconv.Atoi(part)
		result = result*1000 + n
	}
	return result
}

func assetHash(dir, name string) (string, error) {
	file := filepath.Join(dir, name)
	st, err := os.Lstat(file)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxAsset {
		return "", denied
	}
	f, err := os.Open(file)
	if err != nil {
		return "", denied
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return "", denied
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxAsset+1))
	if err != nil || n != st.Size() {
		return "", denied
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// Rebuild from the independently authenticated source templates and local
// outputs. The only value taken from the proposed file is its issue time.
// Never execute anything from the candidate or the rebuild directory.
func reconstruct(dir, tag, commit, issued string) ([]byte, error) {
	number := buildNumber(tag)
	if number == 0 || !revision.MatchString(commit) || commit == strings.Repeat("0", 40) {
		return nil, denied
	}
	read := func(name string) ([]byte, error) { return local.ReadSized(filepath.Join(dir, name), maxScript) }
	script, err := read("install.sh")
	if err != nil || !bytes.HasPrefix(script, []byte("#!/bin/sh\n")) {
		return nil, denied
	}
	ps, err := read("install.ps1")
	if err != nil {
		return nil, denied
	}
	cmd, err := read("install.cmd")
	if err != nil {
		return nil, denied
	}
	// Reject missing or ambiguous substitution points.
	replace := func(file *[]byte, from, to string) {
		if bytes.Count(*file, []byte(from)) != 1 {
			err = denied
			return
		}
		*file = bytes.Replace(*file, []byte(from), []byte(to), 1)
	}
	set := func(field, from, to string) {
		replace(&script, "\n"+field+"="+from+"\n", "\n"+field+"="+to+"\n")
	}
	zero := strings.Repeat("0", 64)
	latest, pinned := releases+"latest/download", releases+"download/"+tag
	replace(&ps, latest, pinned)
	replace(&cmd, latest, pinned)
	set("release_url", "${GHOST_RELEASE_URL:-"+latest+"}", "${GHOST_RELEASE_URL:-"+pinned+"}")
	set("release_build", "0", strconv.Itoa(number))
	set("release_commit", "UNCONFIGURED", commit)
	set("update_issued", "0", issued)
	for _, arch := range []string{"amd64", "arm64"} {
		hash, e := assetHash(dir, "ghost-setup-windows-"+arch+".exe")
		if e != nil {
			return nil, denied
		}
		set("windows_setup_"+arch, "UNCONFIGURED", hash)
		replace(&ps, arch+" = '"+zero+"'", arch+" = '"+hash+"'")
		replace(&cmd, "SETUP_SHA256_"+arch+"="+zero, "SETUP_SHA256_"+arch+"="+hash)
		if value, e := approval.Field(script, "windows_archive_"+arch); e != nil || value != "DISABLED" {
			return nil, denied
		}
	}
	set("windows_ps1", "UNCONFIGURED", fmt.Sprintf("%x", sha256.Sum256(ps)))
	set("windows_cmd", "UNCONFIGURED", fmt.Sprintf("%x", sha256.Sum256(cmd)))
	for _, platform := range []string{"linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64"} {
		hash, e := assetHash(dir, "ghost-verify-"+platform)
		if e != nil {
			return nil, denied
		}
		replace(&script, "\n"+platform+" "+zero+"\n", "\n"+platform+" "+hash+"\n")
		archive := "ghost-node-" + platform + ".tar.gz"
		stream := sha256.New()
		if releasearchive.Write(stream, filepath.Join(dir, platform), number, false) != nil {
			return nil, denied
		}
		replace(&script, "\n"+archive+" "+zero+"\n", fmt.Sprintf("\n%s %x\n", archive, stream.Sum(nil)))
	}
	if err != nil {
		return nil, denied
	}
	return script, nil
}

type checked struct {
	script []byte
	online []byte
	start  time.Time
}

func (c *checked) current(now time.Time) bool {
	return !now.Before(c.start) && now.Before(c.start.Add(approval.Lifetime))
}

// Keep the checked bytes in memory. A subsequent change on the exchange
// volume cannot alter what is signed or what the two signatures must cover.
func (p *pair) check(dir, candidate, previous, tag, commit string, now time.Time) (checked, error) {
	var c checked
	old := buildNumber(previous)
	if old == 0 || buildNumber(tag) <= old {
		return c, denied
	}
	receipt, err := local.ReadFile(filepath.Join(dir, "recovery.receipt"))
	if err != nil || !p.recovered(receipt) {
		return c, denied
	}
	proposed, err := local.ReadSized(candidate, maxScript)
	if err != nil {
		return c, denied
	}
	issue, err := approval.Field(proposed, "update_issued")
	if err != nil || len(issue) > 10 {
		return c, denied
	}
	issued, err := strconv.ParseInt(issue, 10, 64)
	if err != nil || issued < 1 || strconv.FormatInt(issued, 10) != issue {
		return c, denied
	}
	c.start = time.Unix(issued, 0)
	if !c.current(now) {
		return checked{}, denied
	}
	pin, err := approval.Field(proposed, "update_root")
	if err != nil || pin != p.root {
		return checked{}, denied
	}
	online, err := local.ReadFile(filepath.Join(dir, "release-key.pub"))
	if err != nil {
		return checked{}, denied
	}
	pub, err := approval.ParseKey(online)
	if err != nil || pub.Equal(p.ed) || bytes.Count(proposed, online) != 1 ||
		bytes.Count(proposed, []byte("-----BEGIN PUBLIC KEY-----")) != 1 || bytes.Count(proposed, []byte("-----END PUBLIC KEY-----")) != 1 {
		return checked{}, denied
	}
	rebuilt, err := reconstruct(dir, tag, commit, issue)
	if err != nil || !bytes.Equal(rebuilt, proposed) {
		return checked{}, denied
	}
	c.script, c.online = rebuilt, online
	return c, nil
}

func (p *pair) authorize(c checked, role, backup, code, output string, now func() time.Time) error {
	if !c.current(now()) {
		return denied
	}
	sig, err := p.sign(role, backup, code, c.script, approval.Context)
	if err != nil || !c.current(now()) {
		return denied
	}
	return local.Create(output, sig)
}

func (p *pair) combine(c checked, edPath, slhPath, output string, now func() time.Time) error {
	a, err := local.ReadFile(edPath)
	if err != nil || !p.verify(classical, c.script, a, approval.Context) {
		return denied
	}
	b, err := local.ReadFile(slhPath)
	if err != nil || !p.verify(postQuantum, c.script, b, approval.Context) {
		return denied
	}
	both := append(a, b...)
	key, err := approval.Offline(p.root, c.script, both, now())
	if err != nil || !bytes.Equal(key, c.online) || !c.current(now()) {
		return denied
	}
	return local.Create(output, both)
}
