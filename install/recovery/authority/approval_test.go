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
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/install/internal/approval"
	"github.com/ethereum/go-ethereum/install/internal/releasearchive"
	"github.com/ethereum/go-ethereum/install/recovery/internal/local"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func reject(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected refusal")
	}
}
func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return b
}
func edit(t *testing.T, path, from, to string) {
	t.Helper()
	b := read(t, path)
	if bytes.Count(b, []byte(from)) != 1 {
		t.Fatalf("fixture substitution missing or ambiguous in %s", filepath.Base(path))
	}
	must(t, os.WriteFile(path, bytes.Replace(b, []byte(from), []byte(to), 1), 0600))
}

func TestGuardrails(t *testing.T) {
	t.Setenv("CI", "true")
	for _, args := range [][]string{nil, {"new"}, {"new", "both", "bad"}, {"new", classical, "bad"}, {"respond", "pin", "unknown", "key", "exchange"}, {"respond", "pin", classical, "key", "exchange", "code"}, {"approve"}, {"join", "a", "b", "c", "d"}} {
		reject(t, run(args))
	}
	for _, tag := range []string{"v1.02.3", "v0.0.0", "v1.0.1000", "v1.2", "1.0.1", "v2.0.0\n", "v2.0.0-rc"} {
		if buildNumber(tag) != 0 {
			t.Fatal("accepted invalid release tag")
		}
	}
	if buildNumber("v999.999.999") != 999999999 {
		t.Fatal("highest supported tag")
	}
	digest := sha256.Sum256([]byte("test"))
	line := fmt.Sprintf("approve v1.0.0 %x\n", digest)
	if !confirm(strings.NewReader(line), "v1.0.0", digest) {
		t.Fatal("exact confirmation rejected")
	}
	for _, s := range []string{strings.TrimSpace(line), line[:32] + "\n", line[:32] + " extra\n", strings.Replace(line, "approve", "yes", 1), strings.Repeat("x", 200)} {

		if confirm(strings.NewReader(s), "v1.0.0", digest) {
			t.Fatal("incomplete confirmation accepted")
		}
	}
	if confirm(strings.NewReader(line), "v1.0.1", digest) || confirm(strings.NewReader(line), "v1.0.0", [32]byte{}) {
		t.Fatal("wrong tag or digest")
	}
}

const (
	previous = "v4.2.2"
	tag      = "v4.2.3"
	commit   = "0123456789abcdef0123456789abcdef01234567"
)

func command(t *testing.T, c *exec.Cmd) {
	t.Helper()
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("fixture command: %v\n%s", err, out)
	}
}

// Prepare a disposable candidate with the actual release pinning program,
// independently of the Go reconstruction used by the offline devices.
func buildFixture(t *testing.T, dir, dist, pin string, issued time.Time) string {
	t.Helper()
	for _, ext := range []string{"sh", "cmd", "ps1"} {
		name := "install." + ext
		must(t, local.Create(filepath.Join(dir, name), read(t, filepath.Join("../..", name))))
	}
	main := filepath.Join(dir, "install.sh")
	current, err := approval.Field(read(t, main), "update_root")
	must(t, err)
	edit(t, main, "\nupdate_root="+current+"\n", "\nupdate_root="+pin+"\n")
	edit(t, main, string(read(t, "../../release-key.pub")), string(read(t, filepath.Join(dir, "release-key.pub"))))
	for _, name := range []string{"install.sh", "install.cmd", "install.ps1"} {
		must(t, local.Create(filepath.Join(dist, name), read(t, filepath.Join(dir, name))))
	}
	script := filepath.Join(dist, "install.sh")
	asset := func(name string) string {
		data := []byte("rebuilt test asset " + name)
		must(t, local.Create(filepath.Join(dir, name), data))
		must(t, local.Create(filepath.Join(dist, name), data))
		return fmt.Sprintf("%x", sha256.Sum256(data))
	}
	for _, platform := range []string{"linux-amd64", "linux-arm64", "darwin-amd64", "darwin-arm64"} {
		stage := filepath.Join(dir, platform)
		must(t, os.Mkdir(stage, 0700))
		for _, program := range []string{"geth", "ghost-dash"} {
			must(t, local.Create(filepath.Join(stage, program), []byte(program+" "+platform)))
		}
		var archive bytes.Buffer
		must(t, releasearchive.Write(&archive, stage, 4002003, false))
		must(t, local.Create(filepath.Join(dist, "ghost-node-"+platform+".tar.gz"), archive.Bytes()))
		asset("ghost-verify-" + platform)
	}
	zero := strings.Repeat("0", 64)
	for _, arch := range []string{"arm64", "amd64"} {
		hash := asset("ghost-setup-windows-" + arch + ".exe")
		edit(t, script, "windows_setup_"+arch+"=UNCONFIGURED", "windows_setup_"+arch+"="+hash)
		edit(t, filepath.Join(dist, "install.cmd"), "SETUP_SHA256_"+arch+"="+zero, "SETUP_SHA256_"+arch+"="+hash)
		edit(t, filepath.Join(dist, "install.ps1"), arch+" = '"+zero+"'", arch+" = '"+hash+"'")
	}
	c := exec.Command("sh", "../../pin-verifier-hashes.sh", script, dist)
	c.Env = []string{"PATH=" + os.Getenv("PATH"), "GITHUB_ACTIONS=true", "GITHUB_REF_TYPE=tag", "GITHUB_REF_NAME=" + tag}
	command(t, c)
	for _, ext := range []string{"ps1", "cmd"} {
		sum := sha256.Sum256(read(t, filepath.Join(dist, "install."+ext)))
		edit(t, script, "windows_"+ext+"=UNCONFIGURED", fmt.Sprintf("windows_%s=%x", ext, sum))
	}
	edit(t, script, "\nupdate_issued=0\n", "\nupdate_issued="+strconv.FormatInt(issued.Unix(), 10)+"\n")
	edit(t, script, "release_commit=UNCONFIGURED", "release_commit="+commit)
	return script
}

func TestIndependentApproval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("installer pinning requires sh")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "install")
	must(t, os.Mkdir(dir, 0700))
	online := filepath.Join(dir, "release-key.pub")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	defer clear(priv)
	der, err := x509.MarshalPKIXPublicKey(pub)
	must(t, err)
	must(t, local.Create(online, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
	pin := filepath.Join(root, "authority.pub")
	keys := map[string]string{}
	codes := map[string]string{}
	for _, role := range []string{classical, postQuantum} {
		d := filepath.Join(root, role)
		keys[role] = filepath.Join(d, role+".age")
		codes[role] = local.NewCode()
		must(t, prepare(role, d, codes[role]))
		reject(t, prepare(role, d, codes[role]))
		if contents, err := os.ReadDir(d); err != nil || len(contents) != 2 {
			t.Fatal("unexpected backup output")
		}
	}
	ed := filepath.Join(root, classical, classical+".pub")
	slh := filepath.Join(root, postQuantum, postQuantum+".pub")
	reject(t, join(online, slh, ed, pin))
	conflict := filepath.Join(root, "conflict")
	must(t, local.Create(conflict, []byte(base64.StdEncoding.EncodeToString(der)+"\n")))
	reject(t, join(online, conflict, slh, pin))
	must(t, join(online, ed, slh, pin))
	reject(t, join(online, ed, slh, pin))
	p, err := readPair(pin)
	must(t, err)
	for _, bad := range []string{p.root + "\n", p.root + ".", strings.Split(p.root, ".")[0], "UNCONFIGURED", "." + p.root} {
		_, err := parsePair(bad)
		reject(t, err)
	}
	exchange := filepath.Join(root, "exchange")
	receipt := filepath.Join(dir, "recovery.receipt")
	must(t, p.witness(exchange, receipt, func(digest string) error {
		if len(digest) != 64 {
			t.Fatal("missing challenge digest")
		}
		reject(t, p.respond(classical, keys[classical], codes[postQuantum], exchange))
		reject(t, p.respond(postQuantum, keys[classical], codes[classical], exchange))
		for _, role := range []string{postQuantum, classical} {
			must(t, p.respond(role, keys[role], codes[role], exchange))
		}
		return nil
	}, time.Now))
	proof := read(t, receipt)
	if !p.recovered(proof) || p.recovered(proof[1:]) {
		t.Fatal("invalid receipt check")
	}
	for _, pos := range []int{0, 32, len(proof) - 1} {
		changed := bytes.Clone(proof)
		changed[pos] ^= 1
		if p.recovered(changed) {
			t.Fatal("accepted a changed challenge or signature")
		}
	}
	replay := filepath.Join(root, "replay")
	reject(t, p.witness(replay, filepath.Join(root, "replayed"), func(string) error {
		for _, role := range []string{postQuantum, classical} {
			name := role + ".response"
			must(t, local.Create(filepath.Join(replay, name), read(t, filepath.Join(exchange, name))))
		}
		return nil
	}, time.Now))
	expired := filepath.Join(root, "expired")
	start := time.Now()
	now := start
	reject(t, p.witness(expired, filepath.Join(root, "stale"), func(string) error {
		for _, role := range []string{classical, postQuantum} {
			must(t, p.respond(role, keys[role], codes[role], expired))
		}
		now = start.Add(window)
		return nil
	}, func() time.Time { return now }))

	issued := time.Now().Truncate(time.Second).Add(-time.Minute)
	dist := t.TempDir()
	script := buildFixture(t, dir, dist, p.root, issued)
	expected := read(t, script)
	c, err := p.check(dir, script, previous, tag, commit, issued)
	must(t, err)
	if !bytes.Equal(c.script, expected) {
		t.Fatal("candidate differs from workflow")
	}
	rejectCheck := func(ver, ref, rev string, when time.Time) {
		t.Helper()
		_, err := p.check(dir, script, ver, ref, rev, when)
		reject(t, err)
	}
	rejectCheck(previous, tag, commit, issued.Add(-time.Nanosecond))
	rejectCheck(previous, tag, commit, issued.Add(approval.Lifetime))
	rejectCheck(tag, tag, commit, issued)
	rejectCheck("invalid", tag, commit, issued)
	rejectCheck(previous, "v4.2.4", commit, issued)
	rejectCheck(previous, tag, strings.Repeat("a", 40), issued)
	altered := func(path string) {
		original := read(t, path)
		must(t, os.WriteFile(path, append(bytes.Clone(original), 'x'), 0600))
		rejectCheck(previous, tag, commit, issued)
		must(t, os.WriteFile(path, original, 0600))
	}
	altered(script)
	for _, name := range []string{"install.sh", "install.ps1", "install.cmd", "ghost-verify-darwin-amd64", "linux-arm64/geth", "darwin-amd64/ghost-dash", "ghost-setup-windows-amd64.exe", "release-key.pub", "recovery.receipt"} {
		altered(filepath.Join(dir, name))
	}
	for _, field := range []string{"release_build", "release_url", "release_commit", "update_issued", "update_root", "windows_setup_amd64", "windows_archive_arm64"} {
		before, err := approval.Field(expected, field)
		must(t, err)
		edit(t, script, "\n"+field+"="+before+"\n", "\n"+field+"=0"+before+"\n")
		rejectCheck(previous, tag, commit, issued)
		must(t, os.WriteFile(script, expected, 0600))
	}
	edSig := filepath.Join(root, "ed.sig")
	slhSig := filepath.Join(root, "slh.sig")
	output := script + ".root.sig"
	reject(t, p.authorize(c, classical, keys[classical], codes[classical], edSig, func() time.Time { return issued.Add(approval.Lifetime) }))
	must(t, p.authorize(c, classical, keys[classical], codes[classical], edSig, time.Now))
	reject(t, p.combine(c, edSig, slhSig, output, time.Now))
	must(t, p.authorize(c, postQuantum, keys[postQuantum], codes[postQuantum], slhSig, time.Now))
	reject(t, p.combine(c, slhSig, edSig, output, time.Now))
	reject(t, p.combine(c, edSig, filepath.Join(exchange, postQuantum+".response"), output, time.Now))
	reject(t, p.combine(c, edSig, slhSig, output, func() time.Time { return issued.Add(approval.Lifetime) }))
	must(t, p.combine(c, edSig, slhSig, output, time.Now))
	reject(t, p.combine(c, edSig, slhSig, output, time.Now))
	both := read(t, output)
	_, err = approval.Offline(p.root, expected, proof[32:], issued)
	reject(t, err)
	_, err = approval.Offline(p.root, expected, both, issued.Add(approval.Lifetime-time.Nanosecond))
	must(t, err)
	_, err = approval.Check(p.root, expected, nil, both, nil, issued)
	reject(t, err)
	_, err = approval.Check(p.root, expected, ed25519.Sign(priv, expected), both, nil, issued)
	must(t, err)
	// Run the real publication check on local disposable files, without
	// invoking any installer or contacting a service.
	if runtime.GOOS == "linux" {
		checker := filepath.Join(root, "checkcandidate")
		cmd := exec.Command("go", "build", "-mod=readonly", "-o", checker, "./install/checkcandidate")
		cmd.Dir = "../../.."
		command(t, cmd)
		scriptPath, err := filepath.Abs("../../check-approval.sh")
		must(t, err)
		cmd = exec.Command("bash", scriptPath, dist, checker)
		cmd.Dir = root
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SHA=" + commit, "TAG=" + tag}
		command(t, cmd)
	}
}
