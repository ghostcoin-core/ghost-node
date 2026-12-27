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
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/gofrs/flock"

	"github.com/ethereum/go-ethereum/install/internal/approval"
	"github.com/ethereum/go-ethereum/internal/winsvc"
)

// The tests run ghost-setup's logic against a local TLS release server signed
// with a test key, with a fake Run key, fake processes and a fake geth. The
// fake geth.exe is a file whose content says how it behaves: "geth" runs,
// "crashing geth" starts and exits at once, "broken geth" does not run at
// all.

const testAddress = "0x1111222233334444555566667777888899990000"

type signer struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newSigner(t *testing.T) *signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &signer{pub, priv}
}

// tarEntry is one member of a test release archive.
type tarEntry struct {
	name     string
	body     string
	typeflag byte
}

func tarGz(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typeflag
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o755, Typeflag: typ, ModTime: time.Unix(1790000000, 0)}
		if typ == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if typ == tar.TypeSymlink {
			hdr.Linkname = e.body
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// gethArchive is a release archive holding a geth.exe with the content body.
func gethArchive(t *testing.T, body string) []byte {
	return tarGz(t, tarEntry{name: gethExeName, body: body})
}

// releaseServer serves release files over TLS and counts the requests.
type releaseServer struct {
	root  *signer
	pq    slhdsa.PrivateKey
	t     *testing.T
	build uint64
	*httptest.Server
	mu       sync.Mutex
	files    map[string][]byte
	requests int
	caFile   string
}

func newReleaseServer(t *testing.T) *releaseServer {
	t.Helper()
	_, pq, err := slhdsa.GenerateKey(rand.Reader, slhdsa.SHAKE_128s)
	if err != nil {
		t.Fatal(err)
	}
	rs := &releaseServer{root: newSigner(t), pq: pq, t: t, files: make(map[string][]byte)}
	rs.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.mu.Lock()
		defer rs.mu.Unlock()
		rs.requests++
		blob, ok := rs.files[strings.TrimPrefix(r.URL.Path, "/download/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(blob)
	}))
	t.Cleanup(rs.Close)
	rs.caFile = filepath.Join(t.TempDir(), "ca.pem")
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rs.Certificate().Raw})
	if err := os.WriteFile(rs.caFile, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	return rs
}

func (rs *releaseServer) url() string { return rs.URL + "/download" }

// publish serves one independently approved, signed release.
func (rs *releaseServer) publish(s *signer, archive []byte) {
	rs.publishBuild(s, archive, []byte("ghost-setup"), rs.build+1)
}
func (rs *releaseServer) publishBuild(s *signer, archive, setup []byte, build uint64) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.build = build
	pub, _ := x509.MarshalPKIXPublicKey(s.pub)
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})
	issued := time.Date(2026, 10, 26, 8, 0, 0, 0, time.UTC).Unix()
	script := fmt.Appendf(nil, "release_build=%d\nupdate_issued=%d\nupdate_root=%s\nwindows_setup_amd64=%x\nwindows_archive_amd64=%x\n%s", build, issued, rs.authority(), sha256.Sum256(setup), sha256.Sum256(archive), key)
	for name, blob := range map[string][]byte{"install.sh": script, "ghost-node-windows-amd64.tar.gz": archive, "ghost-setup-windows-amd64.exe": setup} {
		rs.files[name] = blob
		rs.files[name+".sig"] = ed25519.Sign(s.priv, blob)
	}
	sig, err := slhdsa.SignDeterministic(&rs.pq, slhdsa.NewMessage(script), []byte("ghost-node/installer-approval/v1"))
	if err != nil {
		rs.t.Fatal(err)
	}
	rs.files["install.sh.root.sig"] = append(ed25519.Sign(rs.root.priv, script), sig...)
}
func (rs *releaseServer) authority() string {
	pub, _ := x509.MarshalPKIXPublicKey(rs.root.pub)
	pq, err := rs.pq.PublicKey().MarshalBinary()
	if err != nil {
		rs.t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub) + "." + base64.StdEncoding.EncodeToString(pq)
}
func (rs *releaseServer) publishSigned(s *signer, archive, sig []byte) {
	rs.publish(s, archive)
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.files["ghost-node-windows-amd64.tar.gz.sig"] = sig
}

func (rs *releaseServer) count() int {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.requests
}

// fakeRunKey is the current user's Run key.
type fakeRunKey struct {
	mu     sync.Mutex
	values map[string]string
}

func (k *fakeRunKey) Get(name string) (string, bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.values[name]
	return v, ok, nil
}

func (k *fakeRunKey) Set(name, value string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.values[name] = value
	return nil
}

func (k *fakeRunKey) Delete(name string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.values, name)
	return nil
}

// fakeUserEnv is the current user's environment.
type fakeUserEnv struct {
	mu     sync.Mutex
	values map[string]string
}

func (u *fakeUserEnv) Get(name string) (string, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	v, ok := u.values[name]
	return v, ok, nil
}

func (u *fakeUserEnv) Set(name, value string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.values[name] = value
	return nil
}

func (u *fakeUserEnv) copy() map[string]string {
	u.mu.Lock()
	defer u.mu.Unlock()
	c := make(map[string]string)
	for k, v := range u.values {
		c[k] = v
	}
	return c
}

// fakeProc is a process the fake processes started.
type fakeProc struct {
	exe     string
	args    []string
	content string // of exe when it started
	threads string // GETH_MINER_THREADS of its environment, "" if none
	alive   bool
}

type fakeProcesses struct {
	mu    sync.Mutex
	procs map[int]*fakeProc
	next  int
	// environ is the environment of the process that starts the node, which
	// the node inherits.
	environ map[string]string
}

// setenv sets a variable of the starting process's environment.
func (p *fakeProcesses) setenv(key, value string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.environ[key] = value
	return nil
}

// setEnviron makes environ the starting process's environment.
func (p *fakeProcesses) setEnviron(environ map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.environ = environ
}

func (p *fakeProcesses) Start(exe string, args []string, logPath string) (int, error) {
	content, err := os.ReadFile(exe)
	if err != nil {
		return 0, err
	}
	if string(content) == "broken geth" {
		return 0, errors.New("not a valid application for this OS platform")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.next++
	p.procs[p.next] = &fakeProc{exe: exe, args: args, content: string(content), threads: p.environ[minerThreadsVar], alive: string(content) != "crashing geth"}
	return p.next, nil
}

func (p *fakeProcesses) Running(pid int, exe string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	proc, ok := p.procs[pid]
	return ok && proc.alive && proc.exe == exe, nil
}

func (p *fakeProcesses) Interrupt(pid int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if proc, ok := p.procs[pid]; ok {
		proc.alive = false
	}
	return nil
}

// running returns the running processes.
func (p *fakeProcesses) running() []*fakeProc {
	p.mu.Lock()
	defer p.mu.Unlock()
	var live []*fakeProc
	for _, proc := range p.procs {
		if proc.alive {
			live = append(live, proc)
		}
	}
	return live
}

func (p *fakeProcesses) started() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.procs)
}

// fakeGeth runs geth commands the way geth.exe answers them.
func fakeGeth(t *testing.T, accounts *int) func(string, ...string) ([]byte, error) {
	return func(exe string, args ...string) ([]byte, error) {
		content, err := os.ReadFile(exe)
		if err != nil {
			return nil, err
		}
		if string(content) == "broken geth" {
			return []byte("this app can't run on your PC"), errors.New("exit status 1")
		}
		switch {
		case len(args) == 1 && args[0] == "version":
			if rest, ok := strings.CutPrefix(string(content), "version:"); ok {
				ver := strings.TrimSpace(strings.SplitN(rest, "\n", 2)[0])
				return []byte("Geth\nVersion: " + ver + "\n"), nil
			}
			return []byte("Geth\nVersion: 1.0.0-test\n"), nil
		case len(args) == 6 && args[0] == "--datadir" && args[2] == "account" && args[3] == "new" && args[4] == "--password":
			if _, err := os.Stat(args[5]); err != nil {
				return nil, fmt.Errorf("no password file: %v", err)
			}
			*accounts++
			return []byte("Your new key was generated\n\nPublic address of the key:   " + testAddress + "\nPath of the secret key file: x\n"), nil
		case len(args) == 4 && args[0] == "--datadir" && args[2] == "init":
			return []byte("Successfully wrote genesis state\n"), nil
		}
		t.Errorf("unexpected geth command: %q", args)
		return nil, errors.New("unexpected command")
	}
}

// env is one user's Windows computer.
type env struct {
	t         *testing.T
	profile   string
	home      string
	selfExe   string
	runKey    *fakeRunKey
	procs     *fakeProcesses
	userEnv   *fakeUserEnv
	cpus      int
	accounts  int
	now       time.Time
	vars      map[string]string
	authority string
	customize func(*setup)
	tools     *fakeTools
	busy      map[int]bool // ports other programs listen on
}

func newEnv(t *testing.T, rs *releaseServer) *env {
	t.Helper()
	root := t.TempDir()
	e := &env{
		t:         t,
		profile:   filepath.Join(root, "profile"),
		selfExe:   filepath.Join(root, "download", setupExeName),
		runKey:    &fakeRunKey{values: make(map[string]string)},
		procs:     &fakeProcesses{procs: make(map[int]*fakeProc), environ: make(map[string]string)},
		userEnv:   &fakeUserEnv{values: make(map[string]string)},
		cpus:      8,
		now:       time.Date(2026, 10, 26, 9, 0, 0, 0, time.UTC),
		authority: rs.authority(),
		tools:     &fakeTools{tasks: make(map[string]*fakeTask), granted: make(map[string]string)},
		busy:      make(map[int]bool),
	}
	e.home = filepath.Join(e.profile, homeDirName)
	e.vars = map[string]string{
		"USERPROFILE":           e.profile,
		"GHOST_RELEASE_URL":     rs.url(),
		"GHOST_INSTALL_CA_FILE": rs.caFile,
	}
	for _, dir := range []string{e.profile, filepath.Dir(e.selfExe), filepath.Join(root, "tmp")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(e.selfExe, []byte("ghost-setup"), 0o700); err != nil {
		t.Fatal(err)
	}
	return e
}

// run runs ghost-setup with args and returns its output.
func (e *env) run(args ...string) (string, error) {
	e.t.Helper()
	m, err := parseArgs(args)
	if err != nil {
		e.t.Fatal(err)
	}
	var out bytes.Buffer
	s, err := newSetup(func(name string) string { return e.vars[name] }, e.selfExe, &out)
	if err != nil {
		return out.String(), err
	}
	s.authority = e.authority
	s.arch = "amd64"
	s.workRoot = filepath.Join(filepath.Dir(e.selfExe), "..", "tmp")
	s.runKey, s.procs = e.runKey, e.procs
	s.userEnv, s.cpus = e.userEnv, e.cpus
	// ghost-setup runs with the user's environment, as at login.
	e.procs.setEnviron(e.userEnv.copy())
	s.setenv = e.procs.setenv
	s.runGeth = fakeGeth(e.t, &e.accounts)
	s.runTool = e.tools.run
	s.portBusy = e.portBusy
	s.now = func() time.Time { return e.now }
	s.sleep = func(time.Duration) {}
	s.runSetup = func(string, string, ...string) ([]byte, error) { return nil, errors.New("unexpected setup handoff") }
	if e.customize != nil {
		e.customize(s)
	}
	err = s.run(m)
	return out.String(), err
}

func (e *env) gethPath() string { return filepath.Join(e.home, "bin", gethExeName) }

func (e *env) installedGeth() string {
	e.t.Helper()
	blob, err := os.ReadFile(e.gethPath())
	if err != nil {
		e.t.Fatal(err)
	}
	return string(blob)
}

// nodeService is the service the node must be installed as.
func (e *env) nodeService() *winsvc.Service {
	return &winsvc.Service{Exe: e.gethPath(), Home: e.home, RunKey: e.runKey, Processes: e.procs}
}

// requireNothingInstalled fails unless the computer is as it was.
func (e *env) requireNothingInstalled() {
	e.t.Helper()
	if _, err := os.Stat(e.home); !errors.Is(err, fs.ErrNotExist) {
		e.t.Errorf("%s exists after a refused install (%v)", e.home, err)
	}
	if len(e.runKey.values) != 0 {
		e.t.Errorf("the Run key was changed: %v", e.runKey.values)
	}
	if n := e.procs.started(); n != 0 {
		e.t.Errorf("%d processes were started", n)
	}
	if vars := e.userEnv.copy(); len(vars) != 0 {
		e.t.Errorf("the user's environment was changed: %v", vars)
	}
	if len(e.tools.tasks) != 0 || len(e.tools.opened) != 0 {
		e.t.Errorf("a scheduled task was made or a link opened: %v %v", e.tools.tasks, e.tools.opened)
	}
	e.requireNoTempLeft()
}

// requireMinesOn fails unless the running node mines on threads cores, and the
// user's environment keeps that number for the node started at login.
func (e *env) requireMinesOn(threads string) {
	e.t.Helper()
	live := e.procs.running()
	if len(live) != 1 {
		e.t.Fatalf("%d nodes are running, not 1", len(live))
	}
	if live[0].threads != threads {
		e.t.Errorf("the node runs with %s=%q, not %q", minerThreadsVar, live[0].threads, threads)
	}
	if got, _, _ := e.userEnv.Get(minerThreadsVar); got != threads {
		e.t.Errorf("the user's environment holds %s=%q, not %q", minerThreadsVar, got, threads)
	}
}

func (e *env) requireNoTempLeft() {
	e.t.Helper()
	left, err := os.ReadDir(filepath.Join(filepath.Dir(filepath.Dir(e.selfExe)), "tmp"))
	if err != nil {
		e.t.Fatal(err)
	}
	if len(left) != 0 {
		e.t.Errorf("temporary files were left: %v", left)
	}
}

// requireRunning fails unless exactly one node runs, the installed geth.exe
// with content, with its config and mining on.
func (e *env) requireRunning(content string) {
	e.t.Helper()
	live := e.procs.running()
	if len(live) != 1 {
		e.t.Fatalf("%d nodes are running, not 1", len(live))
	}
	p := live[0]
	if p.exe != e.gethPath() || p.content != content {
		e.t.Errorf("the running node is %s holding %q, not %s holding %q", p.exe, p.content, e.gethPath(), content)
	}
	want := []string{"--config", filepath.Join(e.home, "config.toml"), "--mine"}
	if strings.Join(p.args, "|") != strings.Join(want, "|") {
		e.t.Errorf("the node runs with %q, not %q", p.args, want)
	}
	st, err := e.nodeService().Status()
	if err != nil {
		e.t.Fatal(err)
	}
	if !st.Running {
		e.t.Error("the node service reports the node is not running")
	}
}

func TestWinSetupCleanInstall(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	rs.publish(s, gethArchive(t, "geth"))
	e := newEnv(t, rs)

	out, err := e.run()
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	if got := e.installedGeth(); got != "geth" {
		t.Errorf("the installed geth.exe holds %q", got)
	}
	setupCopy, err := os.ReadFile(filepath.Join(e.home, setupExeName))
	if err != nil || string(setupCopy) != "ghost-setup" {
		t.Errorf("ghost-setup.exe was not copied into the home directory: %q, %v", setupCopy, err)
	}

	// The config: a new mining address, mining to it, RPC on this computer
	// only, open to the web apps.
	if e.accounts != 1 {
		t.Errorf("%d mining keys were made, not 1", e.accounts)
	}
	config, err := os.ReadFile(filepath.Join(e.home, "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"[Eth.Miner]\nEtherbase = \"" + testAddress + "\"\n",
		"[Node]\n",
		"DataDir = \"" + filepath.Join(e.home, "data") + "\"\n",
		"HTTPHost = \"127.0.0.1\"\n",
		"HTTPPort = 8545\n",
		"HTTPModules = [\"eth\", \"net\", \"web3\", \"ghost\"]\n",
		"HTTPCors = [\"https://app.specter.cash\", \"https://wallet.specter.cash\"]\n",
	} {
		if !strings.Contains(string(config), want) {
			t.Errorf("the config lacks %q:\n%s", want, config)
		}
	}
	if pw, err := os.ReadFile(filepath.Join(e.home, "password")); err != nil || len(strings.TrimSpace(string(pw))) != 64 {
		t.Errorf("the mining key's password file is not a 64-character password: %v", err)
	}

	// The service: installed in the Run key and running.
	svc := e.nodeService()
	if got := e.runKey.values[winsvc.RunValueName]; got != svc.RunCommand() {
		t.Errorf("the Run key starts %q at login, not %q", got, svc.RunCommand())
	}
	st, err := svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !st.Current {
		t.Error("the node service is not installed")
	}
	e.requireRunning("geth")

	if len(e.runKey.values) != 1 {
		t.Errorf("only the node should start at login by default: %v", e.runKey.values)
	}

	for _, want := range []string{
		"the release signature is valid",
		"your mining address: " + testAddress,
		"check its status with: " + winsvc.JoinCommandLine(e.gethPath(), "service", "status", "--home", e.home),
		"automatic updates are off",
		"mining on 4 of the 8 logical CPU cores of this computer. To change the number of cores, set GHOST_MINE_THREADS and rerun the independently verified setup program.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(strings.ToLower(out), "| iex") {
		t.Fatal("setup recommended executing an unverified download")
	}
	e.requireMinesOn("4")
	e.requireNoTempLeft()

	// Run again, it keeps the config and the mining address and runs one node.
	out, err = e.run()
	if err != nil {
		t.Fatalf("second install failed: %v\n%s", err, out)
	}
	if e.accounts != 1 {
		t.Errorf("a second install made another mining key")
	}
	if !strings.Contains(out, "your mining address: "+testAddress) {
		t.Errorf("the second install does not print the kept address:\n%s", out)
	}
	e.requireRunning("geth")
}

func TestWinSetupUpdateChoice(t *testing.T) {
	rs := newReleaseServer(t)
	signer := newSigner(t)
	rs.publish(signer, gethArchive(t, "geth"))
	e := newEnv(t, rs)
	e.vars["GHOST_AUTO_UPDATE"] = "1"
	out, err := e.run()
	if err != nil || !strings.Contains(out, "signed updates are checked daily at login") {
		t.Fatalf("could not enable daily updates: %v %s", err, out)
	}
	want := winsvc.JoinCommandLine(filepath.Join(e.home, setupExeName), "--update", "--daily")
	if got := e.runKey.values[updateValueName]; got != want {
		t.Fatalf("unexpected daily command %q", got)
	}
	delete(e.vars, "GHOST_AUTO_UPDATE")
	if out, err := e.run(); err != nil {
		t.Fatalf("reinstall: %v %s", err, out)
	}
	if _, ok := e.runKey.values[updateValueName]; ok {
		t.Fatal("reinstall retained the previous daily schedule")
	}
	e.requireRunning("geth")
}

func TestWinSetupGenesisAndPort(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	rs.publish(s, tarGz(t, tarEntry{name: "./" + gethExeName, body: "geth"}, tarEntry{name: "genesis.json", body: "{}"}))
	e := newEnv(t, rs)
	e.vars["GHOST_HTTP_PORT"] = "8645"
	e.vars["GHOST_AUTO_UPDATE"] = "1"
	e.vars["GHOST_NO_UPDATE"] = "1"

	out, err := e.run()
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	config, _ := os.ReadFile(filepath.Join(e.home, "config.toml"))
	if !strings.Contains(string(config), "HTTPPort = 8645\n") {
		t.Errorf("GHOST_HTTP_PORT did not move the RPC port:\n%s", config)
	}
	if _, ok := e.runKey.values[updateValueName]; ok {
		t.Error("GHOST_NO_UPDATE=1 still scheduled the daily update")
	}
	if !strings.Contains(out, "automatic updates are off") {
		t.Errorf("the output does not say updates are off:\n%s", out)
	}
	e.requireRunning("geth")
}

func TestWinSetupRefusesTamperedArchive(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	good := gethArchive(t, "geth")
	tampered := append([]byte{}, good...)
	tampered[len(tampered)/2] ^= 0x01
	traversal := tarGz(t, tarEntry{name: "../evil.exe", body: "evil"}, tarEntry{name: gethExeName, body: "geth"})

	tests := []struct {
		name    string
		archive []byte
		sig     []byte
		envURL  string
		want    string
	}{
		{"tampered archive", tampered, ed25519.Sign(s.priv, good), "", "does not match the release key"},
		{"another key's signature", good, ed25519.Sign(other.priv, good), "", "does not match the release key"},
		{"short signature", good, ed25519.Sign(s.priv, good)[:63], "", "not a 64-byte ed25519 signature"},
		{"no signature", good, nil, "", "404"},
		{"plain http", good, ed25519.Sign(s.priv, good), "http://127.0.0.1:1/download", "must be an https URL"},
		{"member outside the directory", traversal, ed25519.Sign(s.priv, traversal), "", "unexpected entry"},
		{"no geth.exe", tarGz(t, tarEntry{name: "geth", body: "geth"}), nil, "", "holds no geth.exe"},
		{"link", tarGz(t, tarEntry{name: gethExeName, body: "C:/Windows/System32/cmd.exe", typeflag: tar.TypeSymlink}), nil, "", "unexpected entry"},
		{"geth.exe does not run", gethArchive(t, "broken geth"), nil, "", "does not run on this computer"},
		{"not a tar.gz", []byte("not an archive"), nil, "", "cannot be read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := newReleaseServer(t)
			sig := tt.sig
			if sig == nil && tt.name != "no signature" {
				sig = ed25519.Sign(s.priv, tt.archive)
			}
			rs.publishSigned(s, tt.archive, sig)
			if tt.name == "no signature" {
				delete(rs.files, "ghost-node-windows-amd64.tar.gz.sig")
			}
			e := newEnv(t, rs)
			if tt.envURL != "" {
				e.vars["GHOST_RELEASE_URL"] = tt.envURL
			}
			out, err := e.run()
			if err == nil {
				t.Fatalf("the install was not refused:\n%s", out)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("the refusal %q does not say %q", err, tt.want)
			}
			if tt.envURL == "" && !strings.Contains(err.Error(), "refusing to install. Nothing was installed") {
				t.Errorf("the refusal %q does not say nothing was installed", err)
			}
			e.requireNothingInstalled()
		})
	}
}

func TestWinSetupRefusesUntrustedServer(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	rs.publish(s, gethArchive(t, "geth"))
	e := newEnv(t, rs)
	delete(e.vars, "GHOST_INSTALL_CA_FILE")
	_, err := e.run()
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("a server with an untrusted certificate was not refused: %v", err)
	}
	e.requireNothingInstalled()
}

// installed returns a computer with the node installed from rs.
func installed(t *testing.T, rs *releaseServer, s *signer) *env {
	t.Helper()
	rs.publish(s, gethArchive(t, "geth"))
	e := newEnv(t, rs)
	if out, err := e.run(); err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	return e
}

func TestWinSetupUpdate(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	e := installed(t, rs, s)
	config, _ := os.ReadFile(filepath.Join(e.home, "config.toml"))
	firstPID := e.procs.running()[0]

	// The same release: nothing to do, the node keeps running.
	out, err := e.run("--update")
	if err != nil || !strings.Contains(out, "the node is up to date") {
		t.Fatalf("an update to the same release: %v\n%s", err, out)
	}
	if live := e.procs.running(); len(live) != 1 || live[0] != firstPID {
		t.Error("an update to the same release restarted the node")
	}

	rs.publish(s, gethArchive(t, "geth v2"))
	out, err = e.run("--update")
	if err != nil {
		t.Fatalf("update failed: %v\n%s", err, out)
	}
	if got := e.installedGeth(); got != "geth v2" {
		t.Errorf("the installed geth.exe holds %q after the update", got)
	}
	e.requireRunning("geth v2")
	if _, err := os.Stat(e.gethPath() + ".previous"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the previous geth.exe was kept after the node restarted: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(e.home, "config.toml"))
	if !bytes.Equal(config, after) || e.accounts != 1 {
		t.Error("the update changed the config or the mining key")
	}
	if !strings.Contains(out, "updated the node to the latest release") {
		t.Errorf("the output does not say the node was updated:\n%s", out)
	}
	e.requireNoTempLeft()
}

// TestWinSetupMovesWebOrigins gives an installed node's config the HTTPCors
// line older installers wrote, with Windows line endings, as a node installed
// before the web apps moved has. An update rewrites that line, and only it, to
// the current one and restarts the node; a config that already has the
// current line is left alone and the node keeps running. A re-run of the
// install moves the line the same way.
func TestWinSetupMovesWebOrigins(t *testing.T) {
	const oldLine = `HTTPCors = ["https://ghost-webapp-alpha.vercel.app", "https://ghost-wallet-nine.vercel.app"]`
	rs := newReleaseServer(t)
	s := newSigner(t)
	e := installed(t, rs, s)
	configFile := filepath.Join(e.home, "config.toml")
	blob, err := os.ReadFile(configFile)
	if err != nil {
		t.Fatal(err)
	}
	current := strings.ReplaceAll(string(blob), "\n", "\r\n")
	if !strings.Contains(current, "\r\n"+corsLine()+"\r\n") {
		t.Fatalf("the config lacks the line %s:\n%s", corsLine(), current)
	}
	old := strings.Replace(current, corsLine(), oldLine, 1)

	for _, args := range [][]string{{"--update"}, nil} {
		if err := os.WriteFile(configFile, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		before := e.procs.running()[0]
		out, err := e.run(args...)
		if err != nil {
			t.Fatalf("ghost-setup %q failed: %v\n%s", args, err, out)
		}
		if got, _ := os.ReadFile(configFile); string(got) != current {
			t.Fatalf("ghost-setup %q did not rewrite only the HTTPCors line; the config went from\n%s\nto\n%s", args, old, got)
		}
		if !strings.Contains(out, "now lets the Ghost web apps reach the node from their current addresses") {
			t.Errorf("ghost-setup %q did not say it moved the web app origins:\n%s", args, out)
		}
		if live := e.procs.running(); len(live) != 1 || live[0] == before {
			t.Errorf("ghost-setup %q did not restart the node on the moved origins", args)
		}
	}

	before := e.procs.running()[0]
	out, err := e.run("--update")
	if err != nil {
		t.Fatalf("an update to the same release: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(configFile); string(got) != current {
		t.Fatalf("an update changed a config that already had the line; it went from\n%s\nto\n%s", current, got)
	}
	if live := e.procs.running(); len(live) != 1 || live[0] != before {
		t.Error("an update with nothing to move restarted the node")
	}
}

func TestWinSetupRefusesTamperedUpdate(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	e := installed(t, rs, s)
	running := e.procs.running()[0]
	runKey := fmt.Sprint(e.runKey.values)

	good := gethArchive(t, "geth v2")
	tampered := gethArchive(t, "evil geth")
	rs.publishSigned(s, tampered, ed25519.Sign(s.priv, good))
	out, err := e.run("--update")
	if err == nil {
		t.Fatalf("a tampered update was applied:\n%s", out)
	}
	if !strings.Contains(err.Error(), "does not match the release key") || !strings.Contains(err.Error(), "Nothing was changed, and the running node was left alone") {
		t.Errorf("the refusal does not say why and that nothing changed: %v", err)
	}
	if got := e.installedGeth(); got != "geth" {
		t.Errorf("a refused update changed geth.exe to %q", got)
	}
	if live := e.procs.running(); len(live) != 1 || live[0] != running {
		t.Error("a refused update stopped or restarted the node")
	}
	if fmt.Sprint(e.runKey.values) != runKey {
		t.Error("a refused update changed the Run key")
	}
	e.requireNoTempLeft()
}

func TestWinSetupUpdateRollsBack(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	e := installed(t, rs, s)

	rs.publish(s, gethArchive(t, "crashing geth"))
	_, err := e.run("--update")
	if err == nil || !strings.Contains(err.Error(), "previous geth.exe was put back and restarted") {
		t.Fatalf("an update that does not start was not rolled back: %v", err)
	}
	if got := e.installedGeth(); got != "geth" {
		t.Errorf("geth.exe holds %q after the rollback", got)
	}
	if _, err := os.Stat(e.gethPath() + ".previous"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the previous geth.exe is still beside it: %v", err)
	}
	e.requireRunning("geth")
}

func TestWinSetupDailyUpdateChecksOnceADay(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	e := installed(t, rs, s)
	rs.publish(s, gethArchive(t, "geth v2"))

	before := rs.count()
	if out, err := e.run("--update", "--daily"); err != nil {
		t.Fatalf("daily update failed: %v\n%s", err, out)
	}
	if rs.count() == before || e.installedGeth() != "geth v2" {
		t.Fatal("the first daily update did not update")
	}

	rs.publish(s, gethArchive(t, "geth v3"))
	e.now = e.now.Add(23 * time.Hour)
	before = rs.count()
	if out, err := e.run("--update", "--daily"); err != nil {
		t.Fatalf("daily update failed: %v\n%s", err, out)
	}
	if rs.count() != before || e.installedGeth() != "geth v2" {
		t.Error("the daily update checked again within a day")
	}

	e.now = e.now.Add(2 * time.Hour)
	if out, err := e.run("--update", "--daily"); err != nil {
		t.Fatalf("daily update failed: %v\n%s", err, out)
	}
	if e.installedGeth() != "geth v3" {
		t.Error("the daily update did not check again after a day")
	}
	e.requireRunning("geth v3")
}

func TestWinSetupUpdateNeedsInstall(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	rs.publish(s, gethArchive(t, "geth"))
	e := newEnv(t, rs)
	_, err := e.run("--update")
	if err == nil || !strings.Contains(err.Error(), "no Ghost node installed") {
		t.Fatalf("an update with nothing installed: %v", err)
	}
	if strings.Contains(strings.ToLower(err.Error()), "| iex") || !strings.Contains(err.Error(), "independently verified") {
		t.Fatal("first installation must require a verified setup program")
	}
	if rs.count() != 0 {
		t.Error("an update with nothing installed downloaded the release")
	}
	e.requireNothingInstalled()
}

func TestWinSetupMemberNames(t *testing.T) {
	for name, ok := range map[string]bool{
		"geth.exe":        true,
		"./geth.exe":      true,
		"dir/file":        true,
		"../geth.exe":     false,
		"a/../../b":       false,
		"/geth.exe":       false,
		`..\geth.exe`:     false,
		"C:geth.exe":      false,
		"geth.exe:stream": false,
		"geth.exe.":       false,
		"geth.exe ":       false,
		"":                false,
	} {
		if _, got := memberName(name); got != ok {
			t.Errorf("memberName(%q) accepted %v, want %v", name, got, ok)
		}
	}
}

func TestWinSetupArgs(t *testing.T) {
	for _, args := range [][]string{{"--daily"}, {"--update", "--now"}, {"install"}} {
		if _, err := parseArgs(args); err == nil {
			t.Errorf("parseArgs(%q) accepted", args)
		}
	}
}

// A single reviewed authority must cover all installer architectures.
func TestWinSetupApprovalPinned(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	pin, err := approval.Field(script, "update_root")
	if err != nil || pin != updateRoot {
		t.Fatal("installer approval roots differ")
	}
}

// login starts the node as the Run key does at login: a new process with the
// user's environment runs geth service start.
func (e *env) login() {
	e.t.Helper()
	if _, err := e.nodeService().Stop(); err != nil {
		e.t.Fatal(err)
	}
	e.procs.setEnviron(e.userEnv.copy())
	if _, _, err := e.nodeService().Start(); err != nil {
		e.t.Fatal(err)
	}
}

// TestWinSetupMinerThreadsDefault installs on computers with various numbers
// of logical cores: the node mines on half of them, rounded down and at least
// one, now and after every login.
func TestWinSetupMinerThreadsDefault(t *testing.T) {
	for cpus, want := range map[int]string{1: "1", 2: "1", 7: "3", 18: "9"} {
		t.Run(fmt.Sprint(cpus), func(t *testing.T) {
			rs := newReleaseServer(t)
			s := newSigner(t)
			rs.publish(s, gethArchive(t, "geth"))
			e := newEnv(t, rs)
			e.cpus = cpus
			out, err := e.run()
			if err != nil {
				t.Fatalf("install failed: %v\n%s", err, out)
			}
			e.requireRunning("geth")
			e.requireMinesOn(want)
			if summary := fmt.Sprintf("mining on %s of the %d logical CPU cores", want, cpus); !strings.Contains(out, summary) {
				t.Errorf("the output lacks %q:\n%s", summary, out)
			}
			e.login()
			e.requireMinesOn(want)
		})
	}
}

// TestWinSetupMinerThreadsSetting installs with GHOST_MINE_THREADS: the node
// mines on that many cores. A re-run or an update without it keeps the
// number; with another, the node restarts on it.
func TestWinSetupMinerThreadsSetting(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	rs.publish(s, gethArchive(t, "geth"))
	e := newEnv(t, rs)
	e.vars["GHOST_MINE_THREADS"] = "6"
	if out, err := e.run(); err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	e.requireMinesOn("6")

	delete(e.vars, "GHOST_MINE_THREADS")
	if out, err := e.run(); err != nil {
		t.Fatalf("second install failed: %v\n%s", err, out)
	}
	e.requireMinesOn("6")

	// An update with nothing new keeps the number and the running node.
	e.login()
	running := e.procs.running()[0]
	out, err := e.run("--update")
	if err != nil || !strings.Contains(out, "the node is up to date") || !strings.Contains(out, "mining on 6 of the 8") {
		t.Fatalf("an update to the same release: %v\n%s", err, out)
	}
	if live := e.procs.running(); len(live) != 1 || live[0] != running {
		t.Error("an update keeping the number of cores restarted the node")
	}

	// An update with another number restarts the node on it.
	e.vars["GHOST_MINE_THREADS"] = "2"
	out, err = e.run("--update")
	if err != nil {
		t.Fatalf("update failed: %v\n%s", err, out)
	}
	if live := e.procs.running(); len(live) != 1 || live[0] == running {
		t.Error("an update with another number of cores did not restart the node")
	}
	e.requireRunning("geth")
	e.requireMinesOn("2")
	if !strings.Contains(out, "restarted the node to mine on 2 of the 8") {
		t.Errorf("the update does not say it restarted the node on 2 cores:\n%s", out)
	}

	// A new release is installed with the number kept.
	delete(e.vars, "GHOST_MINE_THREADS")
	rs.publish(s, gethArchive(t, "geth v2"))
	if out, err := e.run("--update"); err != nil {
		t.Fatalf("update failed: %v\n%s", err, out)
	}
	e.requireRunning("geth v2")
	e.requireMinesOn("2")
	e.login()
	e.requireMinesOn("2")
}

// TestWinSetupMinerThreadsOldInstall updates a node installed before
// ghost-setup set the number of cores, which mines on all of them: the update
// restarts it on half, though the release is the same.
func TestWinSetupMinerThreadsOldInstall(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	e := installed(t, rs, s)
	// As before: nothing in the user's environment, the node started without.
	delete(e.userEnv.values, minerThreadsVar)
	e.login()
	e.requireRunning("geth")
	old := e.procs.running()[0]
	if old.threads != "" {
		t.Fatalf("the old node runs with %s=%q", minerThreadsVar, old.threads)
	}

	e.cpus = 18
	out, err := e.run("--update", "--daily")
	if err != nil {
		t.Fatalf("daily update failed: %v\n%s", err, out)
	}
	if live := e.procs.running(); len(live) != 1 || live[0] == old {
		t.Fatal("the update did not restart the node")
	}
	e.requireRunning("geth")
	e.requireMinesOn("9")
	if !strings.Contains(out, "the node is up to date") || !strings.Contains(out, "restarted the node to mine on 9 of the 18") {
		t.Errorf("the update does not say it restarted the node on 9 cores:\n%s", out)
	}
	e.login()
	e.requireMinesOn("9")
}

// TestWinSetupMinerThreadsRefusesMalformed runs ghost-setup with
// GHOST_MINE_THREADS set to what is not a number of cores: it refuses before
// it downloads anything.
func TestWinSetupMinerThreadsRefusesMalformed(t *testing.T) {
	for _, value := range []string{"0", "00", "02", "-1", "+2", "1.5", "2 ", " 2", "10000", "two", "0x4"} {
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) {
			rs := newReleaseServer(t)
			s := newSigner(t)
			rs.publish(s, gethArchive(t, "geth"))
			e := newEnv(t, rs)
			e.vars["GHOST_MINE_THREADS"] = value
			_, err := e.run()
			want := "GHOST_MINE_THREADS must be the number of CPU cores to mine on, a whole number from 1 to 9999, not '" + value + "'"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("GHOST_MINE_THREADS=%q was not refused saying %q: %v", value, want, err)
			}
			if rs.count() != 0 {
				t.Error("a refused GHOST_MINE_THREADS downloaded the release")
			}
			e.requireNothingInstalled()
		})
	}
}

// fakeTask is a scheduled task of the fake schtasks.
type fakeTask struct {
	xml     string // its definition, decoded from UTF-16
	running bool
	runs    int // how often it was started
	ends    int // how often it was ended
}

// fakeTools is schtasks, icacls and rundll32 as ghost-setup runs them.
type fakeTools struct {
	mu      sync.Mutex
	tasks   map[string]*fakeTask
	granted map[string]string // file: the icacls grant that leaves only it
	opened  []string          // links opened in the browser
}

func (f *fakeTools) run(exe string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case exe == schtasksExe && len(args) >= 3 && args[1] == "/TN":
		name := args[2]
		task := f.tasks[name]
		switch {
		case args[0] == "/Query" && len(args) == 3:
			if task == nil {
				return []byte("ERROR: The system cannot find the file specified."), errors.New("exit status 1")
			}
			return []byte("Ready"), nil
		case args[0] == "/End" && len(args) == 3 && task != nil:
			task.running = false
			task.ends++
			return nil, nil
		case args[0] == "/Run" && len(args) == 3 && task != nil:
			task.running = true
			task.runs++
			return nil, nil
		case args[0] == "/Delete" && len(args) == 4 && args[3] == "/F" && task != nil:
			delete(f.tasks, name)
			return nil, nil
		case args[0] == "/Create" && len(args) == 6 && args[3] == "/XML" && args[5] == "/F":
			blob, err := os.ReadFile(args[4])
			if err != nil {
				return nil, err
			}
			text, err := decodeUTF16(blob)
			if err != nil {
				return []byte("ERROR: " + err.Error()), errors.New("exit status 1")
			}
			if task == nil {
				task = &fakeTask{}
				f.tasks[name] = task
			}
			task.xml = text
			return nil, nil
		}
	case exe == icaclsExe && len(args) == 4 && args[1] == "/inheritance:r" && args[2] == "/grant:r":
		f.granted[strings.TrimSuffix(args[0], ".new")] = args[3]
		return nil, nil
	case exe == "rundll32.exe" && len(args) == 2 && args[0] == "url.dll,FileProtocolHandler":
		f.opened = append(f.opened, args[1])
		return nil, nil
	}
	return []byte("unexpected command"), fmt.Errorf("unexpected command %s %q", exe, args)
}

func (f *fakeTools) task(name string) *fakeTask {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tasks[name]
}

// decodeUTF16 decodes UTF-16LE with a byte order mark, as schtasks reads it.
func decodeUTF16(blob []byte) (string, error) {
	if len(blob) < 2 || blob[0] != 0xff || blob[1] != 0xfe || len(blob)%2 != 0 {
		return "", errors.New("the task file is not UTF-16 with a byte order mark")
	}
	units := make([]uint16, 0, len(blob)/2-1)
	for i := 2; i < len(blob); i += 2 {
		units = append(units, uint16(blob[i])|uint16(blob[i+1])<<8)
	}
	return string(utf16.Decode(units)), nil
}

// taskDef is what the tests read of a task's definition.
type taskDef struct {
	Triggers struct {
		Logon []struct {
			Enabled bool   `xml:"Enabled"`
			UserID  string `xml:"UserId"`
		} `xml:"LogonTrigger"`
	} `xml:"Triggers"`
	Principals struct {
		Principal []struct {
			UserID    string `xml:"UserId"`
			LogonType string `xml:"LogonType"`
			RunLevel  string `xml:"RunLevel"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Actions struct {
		Exec []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

func parseTask(t *testing.T, text string) taskDef {
	t.Helper()
	var def taskDef
	dec := xml.NewDecoder(strings.NewReader(text))
	// The text is decoded already; the declaration still says UTF-16.
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if err := dec.Decode(&def); err != nil {
		t.Fatalf("the task definition does not parse: %v\n%s", err, text)
	}
	return def
}

// portBusy is whether a program listens on the port: another program, or
// the dashboard while its task runs.
func (e *env) portBusy(port int) bool {
	if e.busy[port] {
		return true
	}
	task := e.tools.task(dashTaskName)
	return task != nil && task.running && strings.Contains(task.xml, "--port "+strconv.Itoa(port)+"<")
}

func (e *env) dashPath() string { return filepath.Join(e.home, "bin", dashExeName) }

func (e *env) readFile(name string) string {
	e.t.Helper()
	blob, err := os.ReadFile(name)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(blob)
}

// dashArchive is a release archive holding a geth.exe and a ghost-dash.exe.
func dashArchive(t *testing.T, geth, dash string) []byte {
	return tarGz(t, tarEntry{name: gethExeName, body: geth}, tarEntry{name: dashExeName, body: dash})
}

// dashEnv is a computer whose user is PC\tester, with the release rs serves.
func dashEnv(t *testing.T, rs *releaseServer, s *signer, geth, dash string) *env {
	t.Helper()
	rs.publish(s, dashArchive(t, geth, dash))
	e := newEnv(t, rs)
	e.vars["USERNAME"] = "tester"
	e.vars["USERDOMAIN"] = "PC"
	return e
}

// requireDashboard fails unless ghost-dash.exe holds content and its task
// starts it at the user's login with the node's folder and port, unelevated,
// and runs it now.
func (e *env) requireDashboard(content string, port int) {
	e.t.Helper()
	if got := e.readFile(e.dashPath()); got != content {
		e.t.Errorf("the installed ghost-dash.exe holds %q, not %q", got, content)
	}
	task := e.tools.task(dashTaskName)
	if task == nil {
		e.t.Fatalf("there is no %s task", dashTaskName)
	}
	if !task.running {
		e.t.Errorf("the %s task is not running", dashTaskName)
	}
	def := parseTask(e.t, task.xml)
	if len(def.Triggers.Logon) != 1 || !def.Triggers.Logon[0].Enabled || def.Triggers.Logon[0].UserID != `PC\tester` {
		e.t.Errorf("the task does not start at the login of PC\\tester only: %+v", def.Triggers)
	}
	if len(def.Principals.Principal) != 1 || def.Principals.Principal[0].UserID != `PC\tester` ||
		def.Principals.Principal[0].LogonType != "InteractiveToken" || def.Principals.Principal[0].RunLevel != "LeastPrivilege" {
		e.t.Errorf("the task does not run as the user, unelevated: %+v", def.Principals)
	}
	wantArgs := winsvc.JoinCommandLine("--node-dir", e.home, "--port", strconv.Itoa(port))
	if len(def.Actions.Exec) != 1 || def.Actions.Exec[0].Command != e.dashPath() || def.Actions.Exec[0].Arguments != wantArgs {
		e.t.Errorf("the task runs %+v, not %s %s", def.Actions.Exec, e.dashPath(), wantArgs)
	}
}

// TestWindowsDashboardFirstInstall installs a release with the dashboard: it
// is installed with a new key, runs as its own logon task, and opens in the
// browser. A re-run keeps the key, restarts the dashboard and only prints the
// link.
func TestWindowsDashboardFirstInstall(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	e := dashEnv(t, rs, s, "geth", "dash")

	out, err := e.run()
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	e.requireRunning("geth")
	e.requireDashboard("dash", 8580)

	keyPath := filepath.Join(e.home, dashKeyName)
	key := e.readFile(keyPath)
	if !regexp.MustCompile(`^[0-9a-f]{64}\n$`).MatchString(key) {
		t.Errorf("dashboard-key is not 32 bytes in hex: %q", key)
	}
	if got := e.tools.granted[keyPath]; got != `PC\tester:F` {
		t.Errorf("dashboard-key is not made readable only by PC\\tester: %q", got)
	}
	if fi, err := os.Stat(keyPath); err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("dashboard-key is open to others: %v %v", fi.Mode(), err)
	}
	link := "http://127.0.0.1:8580/"
	if len(e.tools.opened) != 1 || e.tools.opened[0] != link {
		t.Errorf("the first install opened %q, not %s", e.tools.opened, link)
	}
	if !strings.Contains(out, "the node dashboard runs at "+link) {
		t.Errorf("the output does not give the dashboard's link:\n%s", out)
	}
	e.requireNoTempLeft()

	// A re-run, with the dashboard holding its port.
	runs := e.tools.task(dashTaskName).runs
	out, err = e.run()
	if err != nil {
		t.Fatalf("second install failed: %v\n%s", err, out)
	}
	e.requireDashboard("dash", 8580)
	if got := e.readFile(keyPath); got != key {
		t.Error("a re-run changed dashboard-key")
	}
	if task := e.tools.task(dashTaskName); task.runs != runs+1 || task.ends == 0 {
		t.Errorf("a re-run did not restart the dashboard: started %d times, ended %d", task.runs, task.ends)
	}
	if len(e.tools.opened) != 1 {
		t.Errorf("a re-run opened the dashboard again: %q", e.tools.opened)
	}
	if !strings.Contains(out, "the node dashboard runs at "+link) {
		t.Errorf("the re-run does not give the dashboard's link:\n%s", out)
	}
}

// TestWindowsDashboardPort installs with GHOST_DASH_PORT: the dashboard runs
// on it, and re-runs and updates keep it.
func TestWindowsDashboardPort(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	e := dashEnv(t, rs, s, "geth", "dash")
	e.vars["GHOST_DASH_PORT"] = "8590"
	if out, err := e.run(); err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	e.requireDashboard("dash", 8590)
	if len(e.tools.opened) != 1 || e.tools.opened[0] != "http://127.0.0.1:8590/" {
		t.Errorf("the install opened %q", e.tools.opened)
	}

	delete(e.vars, "GHOST_DASH_PORT")
	if out, err := e.run(); err != nil {
		t.Fatalf("second install failed: %v\n%s", err, out)
	}
	e.requireDashboard("dash", 8590)
	out, err := e.run("--update")
	if err != nil {
		t.Fatalf("update failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "the node dashboard runs at http://127.0.0.1:8590/") {
		t.Errorf("the update does not give the dashboard's link:\n%s", out)
	}
}

// TestWindowsDashboardRefusesBusyPort installs while another program holds
// the dashboard's port, or with the node's HTTP port as the dashboard's: the
// install is refused with nothing installed.
func TestWindowsDashboardRefusesBusyPort(t *testing.T) {
	t.Run("busy", func(t *testing.T) {
		rs := newReleaseServer(t)
		s := newSigner(t)
		e := dashEnv(t, rs, s, "geth", "dash")
		e.busy[8580] = true
		_, err := e.run()
		if err == nil || !strings.Contains(err.Error(), "port 8580 on this computer is already in use by another program") ||
			!strings.Contains(err.Error(), "GHOST_DASH_PORT") || !strings.Contains(err.Error(), "Nothing was installed") {
			t.Fatalf("a busy dashboard port was not refused: %v", err)
		}
		e.requireNothingInstalled()

		// Another port is free.
		e.vars["GHOST_DASH_PORT"] = "8581"
		if out, err := e.run(); err != nil {
			t.Fatalf("install on a free port failed: %v\n%s", err, out)
		}
		e.requireDashboard("dash", 8581)
	})
	t.Run("http port", func(t *testing.T) {
		rs := newReleaseServer(t)
		s := newSigner(t)
		e := dashEnv(t, rs, s, "geth", "dash")
		e.vars["GHOST_DASH_PORT"] = "8545"
		_, err := e.run()
		if err == nil || !strings.Contains(err.Error(), "the node's HTTP RPC port") {
			t.Fatalf("the HTTP RPC port as the dashboard's was not refused: %v", err)
		}
		e.requireNothingInstalled()
	})
}

// TestWindowsDashboardRefusesMalformedPort runs ghost-setup with
// GHOST_DASH_PORT set to what is not a port: it refuses before it downloads
// anything.
func TestWindowsDashboardRefusesMalformedPort(t *testing.T) {
	for _, value := range []string{"0", "080", "-1", "+80", "65536", "99999", "port", "85 80", "8580 "} {
		t.Run(fmt.Sprintf("%q", value), func(t *testing.T) {
			rs := newReleaseServer(t)
			s := newSigner(t)
			e := dashEnv(t, rs, s, "geth", "dash")
			e.vars["GHOST_DASH_PORT"] = value
			_, err := e.run()
			if err == nil || !strings.Contains(err.Error(), "GHOST_DASH_PORT must be a port number") {
				t.Fatalf("GHOST_DASH_PORT=%q was not refused: %v", value, err)
			}
			if rs.count() != 0 {
				t.Error("a refused GHOST_DASH_PORT downloaded the release")
			}
			e.requireNothingInstalled()
		})
	}
}

// TestWindowsDashboardSkipped installs with GHOST_NO_DASHBOARD=1: the node is
// installed without the dashboard, and a dashboard installed before is taken
// out, its key kept.
func TestWindowsDashboardSkipped(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	e := dashEnv(t, rs, s, "geth", "dash")
	e.vars["GHOST_NO_DASHBOARD"] = "1"
	out, err := e.run()
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	e.requireRunning("geth")
	for _, name := range []string{e.dashPath(), filepath.Join(e.home, dashKeyName)} {
		if _, err := os.Stat(name); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s was installed with GHOST_NO_DASHBOARD=1 (%v)", name, err)
		}
	}
	if len(e.tools.tasks) != 0 || len(e.tools.opened) != 0 {
		t.Errorf("GHOST_NO_DASHBOARD=1 made a task or opened a link: %v %v", e.tools.tasks, e.tools.opened)
	}
	if !strings.Contains(out, "GHOST_NO_DASHBOARD=1: the node dashboard is not installed") || strings.Contains(out, "127.0.0.1:8580") {
		t.Errorf("the output does not say the dashboard was left out:\n%s", out)
	}

	// Installed with it, then re-run without.
	delete(e.vars, "GHOST_NO_DASHBOARD")
	if out, err := e.run(); err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	e.requireDashboard("dash", 8580)
	if len(e.tools.opened) != 0 {
		t.Errorf("a re-run of an installed node opened the dashboard: %q", e.tools.opened)
	}
	key := e.readFile(filepath.Join(e.home, dashKeyName))
	e.vars["GHOST_NO_DASHBOARD"] = "1"
	if out, err := e.run(); err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	if e.tools.task(dashTaskName) != nil {
		t.Error("GHOST_NO_DASHBOARD=1 left the dashboard's task")
	}
	if _, err := os.Stat(e.dashPath()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("GHOST_NO_DASHBOARD=1 left ghost-dash.exe (%v)", err)
	}
	if got := e.readFile(filepath.Join(e.home, dashKeyName)); got != key {
		t.Error("GHOST_NO_DASHBOARD=1 changed dashboard-key")
	}

	// An update does not bring it back.
	delete(e.vars, "GHOST_NO_DASHBOARD")
	rs.publish(s, dashArchive(t, "geth v2", "dash v2"))
	if out, err := e.run("--update"); err != nil {
		t.Fatalf("update failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(e.dashPath()); !errors.Is(err, fs.ErrNotExist) || e.tools.task(dashTaskName) != nil {
		t.Errorf("an update installed the dashboard left out (%v)", err)
	}
}

// TestWindowsDashboardNoneInRelease installs a release without
// ghost-dash.exe: the node is installed, and the output says there is no
// dashboard.
func TestWindowsDashboardNoneInRelease(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	rs.publish(s, gethArchive(t, "geth"))
	e := newEnv(t, rs)
	e.vars["USERNAME"] = "tester"
	out, err := e.run()
	if err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	e.requireRunning("geth")
	if len(e.tools.tasks) != 0 || len(e.tools.opened) != 0 {
		t.Errorf("a release without a dashboard made a task or opened a link: %v %v", e.tools.tasks, e.tools.opened)
	}
	if !strings.Contains(out, "this release has no node dashboard") {
		t.Errorf("the output does not say the release has no dashboard:\n%s", out)
	}
}

// TestWindowsDashboardUpdate updates an installed dashboard: a new
// ghost-dash.exe replaces it and its task restarts, keeping the key; the same
// one is left running. An update only prints the link.
func TestWindowsDashboardUpdate(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	e := dashEnv(t, rs, s, "geth", "dash")
	if out, err := e.run(); err != nil {
		t.Fatalf("install failed: %v\n%s", err, out)
	}
	key := e.readFile(filepath.Join(e.home, dashKeyName))
	task := e.tools.task(dashTaskName)

	// The same release: the dashboard keeps running.
	runs, ends := task.runs, task.ends
	out, err := e.run("--update")
	if err != nil {
		t.Fatalf("update failed: %v\n%s", err, out)
	}
	if task.runs != runs || task.ends != ends {
		t.Error("an update to the same release restarted the dashboard")
	}
	if !strings.Contains(out, "the node dashboard runs at http://127.0.0.1:8580/") {
		t.Errorf("the update does not give the dashboard's link:\n%s", out)
	}

	// A new node and dashboard.
	rs.publish(s, dashArchive(t, "geth v2", "dash v2"))
	out, err = e.run("--update")
	if err != nil {
		t.Fatalf("update failed: %v\n%s", err, out)
	}
	e.requireRunning("geth v2")
	e.requireDashboard("dash v2", 8580)
	if task.runs != runs+1 || task.ends != ends+1 {
		t.Errorf("the update did not restart the dashboard: started %d times, ended %d", task.runs-runs, task.ends-ends)
	}
	if !strings.Contains(out, "updated the node dashboard and restarted it") {
		t.Errorf("the output does not say the dashboard was updated:\n%s", out)
	}

	// A new dashboard only, from the daily update.
	rs.publish(s, dashArchive(t, "geth v2", "dash v3"))
	if out, err := e.run("--update", "--daily"); err != nil {
		t.Fatalf("daily update failed: %v\n%s", err, out)
	}
	e.requireDashboard("dash v3", 8580)
	if task.runs != runs+2 {
		t.Error("the daily update did not restart the dashboard")
	}
	if got := e.readFile(filepath.Join(e.home, dashKeyName)); got != key {
		t.Error("an update changed dashboard-key")
	}
	if len(e.tools.opened) != 1 {
		t.Errorf("an update opened the dashboard: %q", e.tools.opened)
	}
	e.requireNoTempLeft()
}

// TestWinSetupRefusesWithoutVerifier checks that ghost-setup, while Windows
// nodes cannot verify reveal proofs, refuses an install and an update before
// anything is downloaded or changed, and says why.
func TestWinSetupRefusesWithoutVerifier(t *testing.T) {
	for _, args := range [][]string{nil, {"--update"}, {"--update", "--daily"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 1 {
			t.Errorf("%q: exit code %d, want 1", args, code)
		}
		if !strings.Contains(stderr.String(), "cannot verify reveal proofs") || !strings.Contains(stderr.String(), "Nothing was installed.") {
			t.Errorf("%q: stderr %q does not say why nothing was installed", args, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Errorf("%q: stdout %q", args, stdout.String())
		}
	}
}

func TestWindowsUpdateRefusesDowngrade(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	rs.publish(s, gethArchive(t, "version:2.1.0\nbinary-v2.1.0"))
	e := newEnv(t, rs)
	if out, err := e.run(); err != nil {
		t.Fatalf("install v2.1.0 failed: %v\n%s", err, out)
	}
	e.requireRunning("version:2.1.0\nbinary-v2.1.0")
	startedBefore := e.procs.started()

	// A validly signed older release (2.0.9) is refused before stopping the node or replacing geth.exe.
	rs.publish(s, gethArchive(t, "version:2.0.9\nbinary-v2.0.9"))
	_, err := e.run("--update")
	if err == nil || !strings.Contains(err.Error(), "refusing to downgrade") {
		t.Fatalf("downgrade to 2.0.9 was not refused: %v", err)
	}
	e.requireRunning("version:2.1.0\nbinary-v2.1.0")
	if got := e.procs.started(); got != startedBefore {
		t.Fatalf("downgrade attempt restarted running node (starts %d -> %d)", startedBefore, got)
	}

	// Re-running the installer with a pre-release older than stable (2.1.0-rc1 < 2.1.0) is also refused.
	rs.publish(s, gethArchive(t, "version:2.1.0-rc1\nbinary-v2.1.0-rc1"))
	_, err = e.run()
	if err == nil || !strings.Contains(err.Error(), "refusing to downgrade") {
		t.Fatalf("re-install downgrade to 2.1.0-rc1 was not refused: %v", err)
	}

	// A newer release with a higher signed build upgrades cleanly.
	rs.publish(s, gethArchive(t, "version:2.2.0\nbinary-v2.2.0"))
	if out, err := e.run("--update"); err != nil {
		t.Fatalf("upgrade to 2.2.0 failed: %v\n%s", err, out)
	}
	e.requireRunning("version:2.2.0\nbinary-v2.2.0")
}

func TestWindowsUpdateEnforcesSignedReleaseBuildMonotonicity(t *testing.T) {
	rs := newReleaseServer(t)
	s := newSigner(t)
	buildArchive := func(gethBody, build string) []byte {
		entries := []tarEntry{{name: gethExeName, body: gethBody}}
		if build != "" {
			entries = append(entries, tarEntry{name: "release-build", body: build + "\n"})
		}
		return tarGz(t, entries...)
	}
	// Same geth version string (as params/version.go stays constant across tags),
	// distinguished by the signed release-build embedded inside the archive.
	rs.publishBuild(s, buildArchive("version:1.12.24-unstable\nbuild-2001000", "2001000"), []byte("ghost-setup"), 2001000)
	e := newEnv(t, rs)
	if out, err := e.run(); err != nil {
		t.Fatalf("install build 2001000 failed: %v\n%s", err, out)
	}
	e.requireRunning("version:1.12.24-unstable\nbuild-2001000")
	startedBefore := e.procs.started()

	// Replay of an older signed build with identical geth version is refused.
	rs.publishBuild(s, buildArchive("version:1.12.24-unstable\nbuild-2000999", "2000999"), []byte("ghost-setup"), 2000999)
	if _, err := e.run("--update"); err == nil || !strings.Contains(err.Error(), "refusing to downgrade") {
		t.Fatalf("older release-build replay was not refused: %v", err)
	}

	// Different binary claiming the same build number is refused.
	rs.publishBuild(s, buildArchive("version:1.12.24-unstable\nbuild-2001000-alt", "2001000"), []byte("ghost-setup"), 2001000)
	if _, err := e.run("--update"); err == nil || !strings.Contains(err.Error(), "refusing to downgrade") {
		t.Fatalf("equal-build different-binary replay was not refused: %v", err)
	}

	// Removing the optional inner build does not let a different archive reuse a signed build.
	rs.publishBuild(s, buildArchive("version:1.12.24-unstable\nno-build-file", ""), []byte("ghost-setup"), 2001000)
	if _, err := e.run("--update"); err == nil || !strings.Contains(err.Error(), "refusing to downgrade") {
		t.Fatalf("archive without release-build was not refused: %v", err)
	}
	if got := e.procs.started(); got != startedBefore {
		t.Fatalf("refused downgrade attempts restarted node (%d -> %d)", startedBefore, got)
	}

	// Re-checking the exact same archive (same binary + same build) is an up-to-date no-op.
	rs.publishBuild(s, buildArchive("version:1.12.24-unstable\nbuild-2001000", "2001000"), []byte("ghost-setup"), 2001000)
	if out, err := e.run("--update"); err != nil || !strings.Contains(out, "up to date") {
		t.Fatalf("same archive up-to-date check failed: err=%v out=%s", err, out)
	}

	// Strictly higher signed release-build upgrades cleanly even with identical geth version.
	rs.publishBuild(s, buildArchive("version:1.12.24-unstable\nbuild-2002000", "2002000"), []byte("ghost-setup"), 2002000)
	if out, err := e.run("--update"); err != nil {
		t.Fatalf("upgrade to build 2002000 failed: %v\n%s", err, out)
	}
	e.requireRunning("version:1.12.24-unstable\nbuild-2002000")
}

// A signed archive from another build, a missing approval and stale
// metadata must be rejected before any downloaded program executes.
func TestWindowsRefusesUnapprovedReleaseBeforeExecution(t *testing.T) {
	for _, name := range []string{"missing approval", "expired", "older", "zero", "same number other archive", "same number other setup", "swapped signed archive", "swapped signed setup", "missing setup signature", "wrong signer", "damaged receipt", "missing receipt", "damaged build", "wrong inner build"} {
		t.Run(name, func(t *testing.T) {
			rs := newReleaseServer(t)
			signer := newSigner(t)
			e := installed(t, rs, signer)
			state := e.readFile(filepath.Join(e.home, "update-approval"))
			floor := e.readFile(filepath.Join(e.home, "release-build"))
			before := e.procs.started()
			old := rs.files["ghost-node-windows-amd64.tar.gz"]
			oldSig := rs.files["ghost-node-windows-amd64.tar.gz.sig"]
			rs.publishBuild(signer, gethArchive(t, "geth v2"), []byte("next-setup"), 3)
			switch name {
			case "missing approval":
				delete(rs.files, "install.sh.root.sig")
			case "expired":
				e.now = e.now.Add(30 * 24 * time.Hour)
			case "older":
				rs.publishBuild(signer, gethArchive(t, "geth"), []byte("ghost-setup"), 5)
				if out, err := e.run("--update"); err != nil {
					t.Fatalf("same node newer build: %v %s", err, out)
				}
				state = e.readFile(filepath.Join(e.home, "update-approval"))
				floor = e.readFile(filepath.Join(e.home, "release-build"))
				if floor != "5\n" {
					t.Fatal("a release with unchanged geth did not advance the build")
				}
				rs.publishBuild(signer, old, []byte("ghost-setup"), 4)
			case "zero":
				rs.publishBuild(signer, old, []byte("ghost-setup"), 0)
			case "same number other archive":
				rs.publishBuild(signer, gethArchive(t, "new binary"), []byte("ghost-setup"), 1)
			case "same number other setup":
				rs.publishBuild(signer, old, []byte("another setup"), 1)
			case "swapped signed archive":
				rs.files["ghost-node-windows-amd64.tar.gz"] = old
				rs.files["ghost-node-windows-amd64.tar.gz.sig"] = oldSig
			case "swapped signed setup":
				other := []byte("another signed setup")
				rs.files["ghost-setup-windows-amd64.exe"] = other
				rs.files["ghost-setup-windows-amd64.exe.sig"] = ed25519.Sign(signer.priv, other)
			case "missing setup signature":
				delete(rs.files, "ghost-setup-windows-amd64.exe.sig")
			case "wrong signer":
				rs.files["install.sh.sig"] = ed25519.Sign(newSigner(t).priv, rs.files["install.sh"])
			case "damaged receipt":
				state = "damaged\n"
				if err := os.WriteFile(filepath.Join(e.home, "update-approval"), []byte(state), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing receipt":
				if err := os.Remove(filepath.Join(e.home, "update-approval")); err != nil {
					t.Fatal(err)
				}
			case "damaged build":
				floor = "bad\n"
				if err := os.WriteFile(filepath.Join(e.home, "release-build"), []byte(floor), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong inner build":
				rs.publishBuild(signer, tarGz(t, tarEntry{name: gethExeName, body: "new"}, tarEntry{name: "release-build", body: "1\n"}), []byte("ghost-setup"), 4)
			}
			e.customize = func(s *setup) {
				s.runGeth = func(string, ...string) ([]byte, error) {
					t.Fatal("executed a binary before checking release approval")
					return nil, nil
				}
				s.runSetup = func(string, string, ...string) ([]byte, error) {
					t.Fatal("unauthorized setup handoff")
					return nil, nil
				}
			}
			for _, args := range [][]string{{"--update"}, nil} {
				if out, err := e.run(args...); err == nil {
					t.Fatalf("accepted invalid release: %s", out)
				}
			}
			if e.procs.started() != before || e.installedGeth() != "geth" || e.readFile(filepath.Join(e.home, "release-build")) != floor {
				t.Fatal("rejection changed the installed release")
			}
			if name != "missing receipt" && e.readFile(filepath.Join(e.home, "update-approval")) != state {
				t.Fatal("release approval changed")
			}
		})
	}
}

// Re-enter the real installer using a different setup image, the exact
// expected approval, and a config change made by that image only. The
// original updater must never apply its own logic after the handoff.
func TestWindowsSignedSetupHandoff(t *testing.T) {
	for _, variant := range []string{"daily", "manual opt-out", "release changed", "interrupted"} {
		t.Run(variant, func(t *testing.T) {
			rs := newReleaseServer(t)
			signer := newSigner(t)
			e := installed(t, rs, signer)
			key := e.runKey
			if variant != "manual opt-out" {
				cmd := winsvc.JoinCommandLine(filepath.Join(e.home, setupExeName), "--update", "--daily")
				if err := key.Set(updateValueName, cmd); err != nil {
					t.Fatal(err)
				}
			}
			old := e.readFile(filepath.Join(e.home, "config.toml"))
			oldSetup := filepath.Join(e.home, setupExeName)

			next := newSigner(t)
			archive := gethArchive(t, "geth")
			image := []byte("signed successor")
			rs.publishBuild(next, archive, image, 2)
			var launched string
			var fail = variant == "interrupted"
			setParent := func(s *setup) {
				s.self = oldSetup
				s.runSetup = func(exe, expected string, args ...string) ([]byte, error) {
					if exe == oldSetup || e.readFile(exe) != string(image) || expected != fmt.Sprintf("%x", sha256.Sum256(rs.files["install.sh"])) || strings.Join(args, " ") != "--update" {
						t.Fatal("unexpected handoff")
					}
					launched = exe
					if fail {
						return nil, errors.New("interrupted launch")
					}
					if variant == "release changed" {
						rs.publishBuild(next, archive, image, 3)
					}
					parent := e.customize
					defer func() { e.customize = parent }()
					e.customize = func(child *setup) {
						child.self = exe
						child.expected = expected
					}
					previous := webOrigins
					defer func() { webOrigins = previous }()
					webOrigins = []string{"https://example.com"}
					out, err := e.run(args...)
					return []byte(out), err
				}
			}
			e.customize = setParent
			args := []string{"--update"}
			if variant == "daily" {
				args = append(args, "--daily")
			}
			out, err := e.run(args...)
			if launched == "" {
				t.Fatalf("no handoff: %v %s", err, out)
			}
			if variant == "release changed" || fail {
				if err == nil || e.readFile(filepath.Join(e.home, "config.toml")) != old {
					t.Fatal("failed handoff applied the update")
				}
				if variant == "release changed" {
					return
				}
				fail = false
				rs.publishBuild(signer, archive, []byte("ghost-setup"), 1)
				if _, err := e.run("--update"); err == nil {
					t.Fatal("lost the release floor after interruption")
				}
				rs.publishBuild(next, archive, image, 2)
				out, err = e.run("--update")
			}
			if err != nil {
				t.Fatalf("update: %v %s", err, out)
			}
			config := e.readFile(filepath.Join(e.home, "config.toml"))
			if !strings.Contains(config, "https://example.com") || e.readFile(filepath.Join(e.home, "release-build")) != "2\n" {
				t.Fatal("successor did not apply its configuration change")
			}
			cmd, enabled, err := key.Get(updateValueName)
			if err != nil || enabled != (variant != "manual opt-out") || enabled && cmd != winsvc.JoinCommandLine(launched, "--update", "--daily") {
				t.Fatalf("unexpected next updater %q", cmd)
			}
		})
	}
}

func TestWindowsSerializesActivationAndRequiresWritableFloor(t *testing.T) {
	rs := newReleaseServer(t)
	signer := newSigner(t)
	e := installed(t, rs, signer)
	before := e.procs.started()
	rs.publish(signer, gethArchive(t, "geth v2"))
	guard := flock.New(e.home + ".setup.lock")
	ok, err := guard.TryLock()
	if err != nil || !ok {
		t.Fatal("cannot acquire setup lock")
	}
	requests := rs.count()
	_, err = e.run("--update")
	if unlockErr := guard.Unlock(); unlockErr != nil {
		t.Fatal(unlockErr)
	}
	if err == nil || rs.count() != requests {
		t.Fatal("second installer started a concurrent update")
	}
	// A read-only destination after reserving the minimum must leave the
	// old executable intact and permit only a retry of this release.
	blocked := filepath.Join(e.home, "release-build.new")
	if err := os.Mkdir(blocked, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := e.run("--update"); err == nil {
		t.Fatal("ignored a release state error")
	}
	if e.procs.started() != before || e.installedGeth() != "geth" {
		t.Fatal("activation started without a saved floor")
	}
	if err := os.Remove(blocked); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if _, err := e.run("--update"); err != nil {
		t.Fatal(err)
	}
	if e.installedGeth() != "geth v2" {
		t.Fatal("could not retry interrupted activation")
	}
}
