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
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/internal/winsvc"
)

// releaseKey is the release key: the public half of the key that signs every
// release. The same key is install/release-key.pub; a test keeps the two equal.
const releaseKey = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA/5nNW/CysxPVl+S5p5VJxi2ywNlEl3HQ1/BzHSAQZ3A=
-----END PUBLIC KEY-----
`

const (
	// defaultReleaseURL is where the latest release is downloaded from. The
	// install.ps1 and install.cmd scripts name the same.
	defaultReleaseURL = "https://github.com/ghostcoin-core/ghost-node/releases/latest/download"

	// updateValueName is the Run key value that runs the daily update.
	updateValueName = "GhostNodeUpdate"

	homeDirName    = ".ghost-node"
	gethExeName    = "geth.exe"
	setupExeName   = "ghost-setup.exe"
	defaultPort    = 8545
	userAgent      = "ghost-node-installer"
	maxRedirects   = 8
	maxArchiveSize = 1 << 30 // a release archive is well under this
	maxUnpacked    = 4 << 30

	// updateInterval is how often the login-time update checks at most.
	updateInterval = 24 * time.Hour

	// startCheck is how long after starting the node it must still run to
	// count as started.
	startCheck = 5 * time.Second

	installLine = "irm https://get.specter.cash/win | iex"

	// minerThreadsVar is the environment variable geth reads as
	// --miner.threads. The Run key starts the node with its config and --mine
	// only, so the number of cores it mines on is this variable of the user's
	// environment, which programs started at login inherit.
	minerThreadsVar = "GETH_MINER_THREADS"
)

// minerThreadsPattern is a number of cores GHOST_MINE_THREADS may give.
var minerThreadsPattern = regexp.MustCompile(`^[1-9][0-9]{0,3}$`)

// webOrigins are the Ghost web apps the node's HTTP RPC allows: their current
// addresses, then their older ones, which still serve them.
var webOrigins = []string{"https://app.specter.cash", "https://wallet.specter.cash", "https://ghost-webapp-alpha.vercel.app", "https://ghost-wallet-nine.vercel.app"}

// configCors matches the config's HTTPCors line, without its line ending.
var configCors = regexp.MustCompile(`(?m)^HTTPCors = [^\r\n]*`)

// corsLine is the config's HTTPCors line, which allows webOrigins.
func corsLine() string {
	origins := make([]string, len(webOrigins))
	for i, o := range webOrigins {
		origins[i] = strconv.Quote(o)
	}
	return "HTTPCors = [" + strings.Join(origins, ", ") + "]"
}

// mode is what ghost-setup was asked to do.
type mode int

const (
	modeInstall mode = iota
	// --update
	modeUpdate
	// --update --daily: at most once a day, from the Run key
	modeDailyUpdate
)

func parseArgs(args []string) (mode, error) {
	switch strings.Join(args, " ") {
	case "":
		return modeInstall, nil
	case "--update":
		return modeUpdate, nil
	case "--update --daily":
		return modeDailyUpdate, nil
	}
	return 0, errors.New("usage: ghost-setup.exe [--update [--daily]]")
}

// userEnv is the current user's environment variables, the ones every
// program started at login inherits.
type userEnv interface {
	// Get returns the variable name, and false when there is none.
	Get(name string) (value string, ok bool, err error)
	// Set writes the variable name.
	Set(name, value string) error
}

// setup installs and updates the node of one user.
type setup struct {
	releaseURL string // https, with no trailing slash
	client     *http.Client
	key        ed25519.PublicKey
	arch       string // amd64 or arm64
	home       string // %USERPROFILE%\.ghost-node
	self       string // this ghost-setup.exe, copied into home
	workRoot   string // where temporary directories are made; "" is the system's
	httpPort   int
	autoUpdate bool
	threads    int // GHOST_MINE_THREADS's number of cores, 0 when unset
	cpus       int // this computer's logical cores

	dashboard   bool   // install the node dashboard: GHOST_NO_DASHBOARD is not 1
	dashPortEnv int    // GHOST_DASH_PORT's port, 0 when unset
	user        string // DOMAIN\name of the user, whose login starts the dashboard

	runKey  winsvc.RunKey
	procs   winsvc.Processes
	userEnv userEnv

	// setenv sets a variable of this process's environment, which the node
	// it starts inherits.
	setenv func(key, value string) error

	// runGeth runs the geth executable exe with args to completion and
	// returns its output.
	runGeth func(exe string, args ...string) ([]byte, error)
	// runTool runs a Windows tool, schtasks, icacls or rundll32, to
	// completion and returns its output.
	runTool func(exe string, args ...string) ([]byte, error)
	// portBusy reports whether a program listens on 127.0.0.1 at a port.
	portBusy func(port int) bool
	now      func() time.Time
	sleep    func(time.Duration)
	out      io.Writer
}

// newSetup returns the setup that getenv's environment asks for, with the
// pinned release key. Its Run key and processes are left for the caller.
func newSetup(getenv func(string) string, self string, out io.Writer) (*setup, error) {
	key, err := parseKey([]byte(releaseKey))
	if err != nil {
		return nil, fmt.Errorf("the pinned release key: %w", err)
	}
	profile := getenv("USERPROFILE")
	if profile == "" || !filepath.IsAbs(profile) {
		return nil, errors.New("USERPROFILE is not set to a directory, so there is nowhere to install the node")
	}
	releaseURL := strings.TrimRight(getenv("GHOST_RELEASE_URL"), "/")
	if releaseURL == "" {
		releaseURL = defaultReleaseURL
	}
	if u, err := url.Parse(releaseURL); err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("GHOST_RELEASE_URL must be an https URL, not %s", releaseURL)
	}
	port := defaultPort
	if p := getenv("GHOST_HTTP_PORT"); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil || port <= 0 || port > 65535 || strings.HasPrefix(p, "0") {
			return nil, fmt.Errorf("GHOST_HTTP_PORT is not a port number: %s", p)
		}
	}
	threads := 0
	if v := getenv("GHOST_MINE_THREADS"); v != "" {
		if threads = parseThreads(v); threads == 0 {
			return nil, fmt.Errorf("GHOST_MINE_THREADS must be the number of CPU cores to mine on, a whole number from 1 to 9999, not '%s'; nothing was installed or changed", v)
		}
	}
	dashPort := 0
	if p := getenv("GHOST_DASH_PORT"); p != "" {
		if dashPort = parsePort(p); dashPort == 0 {
			return nil, fmt.Errorf("GHOST_DASH_PORT must be a port number for the node dashboard, not '%s'; nothing was installed or changed", p)
		}
	}
	user := getenv("USERNAME")
	if domain := getenv("USERDOMAIN"); user != "" && domain != "" {
		user = domain + `\` + user
	}
	client, err := newClient(getenv("GHOST_INSTALL_CA_FILE"))
	if err != nil {
		return nil, err
	}
	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return nil, fmt.Errorf("there is no Ghost node release for %s processors; releases are for amd64 and arm64", arch)
	}
	return &setup{
		releaseURL:  releaseURL,
		client:      client,
		key:         key,
		arch:        arch,
		home:        filepath.Join(profile, homeDirName),
		self:        self,
		httpPort:    port,
		autoUpdate:  getenv("GHOST_NO_UPDATE") != "1",
		threads:     threads,
		cpus:        runtime.NumCPU(),
		dashboard:   getenv("GHOST_NO_DASHBOARD") != "1",
		dashPortEnv: dashPort,
		user:        user,
		setenv:      os.Setenv,
		runGeth:     runCommand,
		runTool:     runCommand,
		portBusy:    portInUse,
		now:         time.Now,
		sleep:       time.Sleep,
		out:         out,
	}, nil
}

// newClient returns the https client of the downloads. With a CA file it
// trusts only the certificates in it, as curl --cacert does.
func newClient(caFile string) (*http.Client, error) {
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		blob, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("GHOST_INSTALL_CA_FILE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(blob) {
			return nil, fmt.Errorf("GHOST_INSTALL_CA_FILE %s holds no PEM certificate", caFile)
		}
		tlsConf.RootCAs = pool
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       tlsConf,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   30 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return fmt.Errorf("more than %d redirects", maxRedirects)
			}
			if req.URL.Scheme != "https" {
				return fmt.Errorf("will not follow a redirect to %s, which is not an https URL", req.URL)
			}
			return nil
		},
	}, nil
}

func runCommand(exe string, args ...string) ([]byte, error) {
	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	return cmd.CombinedOutput()
}

// spkiPrefix is the DER of an ed25519 SubjectPublicKeyInfo up to the key's
// 32 bytes (RFC 8410).
var spkiPrefix = []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}

// parseKey returns the ed25519 key of a PEM "PUBLIC KEY" block holding
// nothing else.
func parseKey(keyFile []byte) (ed25519.PublicKey, error) {
	block, rest := pem.Decode(keyFile)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("not one PEM PUBLIC KEY block")
	}
	der := block.Bytes
	if len(der) != len(spkiPrefix)+ed25519.PublicKeySize || !bytes.HasPrefix(der, spkiPrefix) {
		return nil, errors.New("not an ed25519 public key")
	}
	return ed25519.PublicKey(der[len(spkiPrefix):]), nil
}

func (s *setup) say(format string, args ...any) {
	fmt.Fprintf(s.out, "ghost-node: "+format+"\n", args...)
}

func (s *setup) binDir() string     { return filepath.Join(s.home, "bin") }
func (s *setup) gethPath() string   { return filepath.Join(s.binDir(), gethExeName) }
func (s *setup) setupPath() string  { return filepath.Join(s.home, setupExeName) }
func (s *setup) dataDir() string    { return filepath.Join(s.home, "data") }
func (s *setup) password() string   { return filepath.Join(s.home, "password") }
func (s *setup) stampPath() string  { return filepath.Join(s.home, "update.checked") }
func (s *setup) assetName() string  { return "ghost-node-windows-" + s.arch + ".tar.gz" }
func (s *setup) configPath() string { return s.service().ConfigPath() }

// updateCmd is the command line of the daily update in the Run key.
func (s *setup) updateCmd() string {
	return winsvc.JoinCommandLine(s.setupPath(), "--update", "--daily")
}

// service is the node's per-user service.
func (s *setup) service() *winsvc.Service {
	return &winsvc.Service{Exe: s.gethPath(), Home: s.home, RunKey: s.runKey, Processes: s.procs, Sleep: s.sleep}
}

// parseThreads returns the number of cores v gives, or 0 when it is not a
// whole number from 1 to 9999.
func parseThreads(v string) int {
	if !minerThreadsPattern.MatchString(v) {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0
	}
	return n
}

// minerThreads returns the number of cores the node mines on:
// GHOST_MINE_THREADS's, else the number kept in the user's environment, else
// half this computer's logical cores, rounded down and at least 1. It reports
// whether that is not the number kept.
func (s *setup) minerThreads() (int, bool, error) {
	kept := 0
	if v, ok, err := s.userEnv.Get(minerThreadsVar); err != nil {
		return 0, false, fmt.Errorf("could not read %s of the user's environment: %w", minerThreadsVar, err)
	} else if ok {
		kept = parseThreads(v)
	}
	n := s.threads
	if n == 0 {
		n = kept
	}
	if n == 0 {
		n = max(s.cpus/2, 1)
	}
	return n, n != kept, nil
}

// applyThreads keeps n in the user's environment when changed, for the node
// the Run key starts at login, and sets it in this process's, for the node
// started from here.
func (s *setup) applyThreads(n int, changed bool) error {
	v := strconv.Itoa(n)
	if changed {
		if err := s.userEnv.Set(minerThreadsVar, v); err != nil {
			return fmt.Errorf("could not set %s in the user's environment: %w", minerThreadsVar, err)
		}
	}
	if err := s.setenv(minerThreadsVar, v); err != nil {
		return fmt.Errorf("could not set %s: %w", minerThreadsVar, err)
	}
	return nil
}

// threadsSummary says how many cores the node mines on.
func (s *setup) threadsSummary(n int) string {
	return fmt.Sprintf("%d of the %d logical CPU cores of this computer", n, s.cpus)
}

func (s *setup) run(m mode) error {
	if s.runKey == nil || s.procs == nil || s.runGeth == nil || s.userEnv == nil || s.setenv == nil || s.runTool == nil || s.portBusy == nil {
		return errors.New("the setup has no Run key, process, environment or geth access")
	}
	if m == modeInstall {
		return s.install()
	}
	return s.update(m == modeDailyUpdate)
}

// release is a verified and unpacked release.
type release struct {
	geth     string // its geth.exe
	genesis  string // its genesis.json, "" if it has the network built in
	sum      [32]byte
	version  semver
	build    uint64 // monotonic release build number signed inside the archive
	hasBuild bool
	dash     string // its ghost-dash.exe, "" if it has no dashboard
	dashSum  [32]byte
}

// semver is a parsed MAJOR.MINOR.PATCH[-PRERELEASE] release version used to
// block silent release downgrades during updates.
type semver struct {
	major int
	minor int
	patch int
	pre   string
}

func (v semver) String() string {
	base := fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.patch)
	if v.pre != "" {
		return base + "-" + v.pre
	}
	return base
}

var (
	gethVersionLine = regexp.MustCompile(`(?m)^Version:\s*v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?\r?$`)
	semverExact     = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$`)
)

func parseSemverString(raw string) (semver, bool) {
	m := semverExact.FindStringSubmatch(strings.TrimSpace(raw))
	if m == nil {
		return semver{}, false
	}
	maj, err1 := strconv.Atoi(m[1])
	min, err2 := strconv.Atoi(m[2])
	pat, err3 := strconv.Atoi(m[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return semver{}, false
	}
	return semver{major: maj, minor: min, patch: pat, pre: m[4]}, true
}

func parseGethVersion(out []byte) (semver, bool) {
	m := gethVersionLine.FindSubmatch(out)
	if m == nil {
		return semver{}, false
	}
	maj, err1 := strconv.Atoi(string(m[1]))
	min, err2 := strconv.Atoi(string(m[2]))
	pat, err3 := strconv.Atoi(string(m[3]))
	if err1 != nil || err2 != nil || err3 != nil {
		return semver{}, false
	}
	return semver{major: maj, minor: min, patch: pat, pre: string(m[4])}, true
}

// compareSemver returns -1 if a < b, 0 if a == b, and +1 if a > b following
// SemVer 2.0.0 precedence (a release without pre-release outranks one with it).
func compareSemver(a, b semver) int {
	if a.major != b.major {
		if a.major < b.major {
			return -1
		}
		return 1
	}
	if a.minor != b.minor {
		if a.minor < b.minor {
			return -1
		}
		return 1
	}
	if a.patch != b.patch {
		if a.patch < b.patch {
			return -1
		}
		return 1
	}
	if a.pre == b.pre {
		return 0
	}
	if a.pre == "" {
		return 1
	}
	if b.pre == "" {
		return -1
	}
	ap := strings.Split(a.pre, ".")
	bp := strings.Split(b.pre, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		if ap[i] == bp[i] {
			continue
		}
		an, aErr := strconv.Atoi(ap[i])
		bn, bErr := strconv.Atoi(bp[i])
		switch {
		case aErr == nil && bErr == nil:
			if an < bn {
				return -1
			}
			return 1
		case aErr == nil:
			return -1
		case bErr == nil:
			return 1
		default:
			if ap[i] < bp[i] {
				return -1
			}
			return 1
		}
	}
	if len(ap) < len(bp) {
		return -1
	}
	if len(ap) > len(bp) {
		return 1
	}
	return 0
}

func (s *setup) versionPath() string { return filepath.Join(s.home, "release-version") }
func (s *setup) buildPath() string   { return filepath.Join(s.home, "release-build") }

func parseReleaseBuild(blob []byte) (uint64, bool) {
	line := strings.TrimSpace(string(blob))
	if line == "" {
		return 0, false
	}
	for _, r := range line {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(line, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func (s *setup) installedBuild() uint64 {
	blob, err := os.ReadFile(s.buildPath())
	if err != nil {
		return 0
	}
	n, ok := parseReleaseBuild(blob)
	if !ok {
		return 0
	}
	return n
}

// installedVersion returns the highest known version already installed,
// checking both the installed geth binary and the recorded release-version
// high-water mark.
func (s *setup) installedVersion() (semver, bool) {
	var (
		best semver
		have bool
	)
	if blob, err := os.ReadFile(s.versionPath()); err == nil {
		if v, ok := parseSemverString(string(blob)); ok {
			best, have = v, true
		}
	}
	if isFile(s.gethPath()) {
		if out, err := s.runGeth(s.gethPath(), "version"); err == nil {
			if v, ok := parseGethVersion(out); ok && (!have || compareSemver(v, best) > 0) {
				best, have = v, true
			}
		}
	}
	return best, have
}

// checkNotDowngrade enforces monotonic release progression. When an installed
// release recorded an authenticated release-build number (> 0), any replacement
// binary must carry a strictly higher signed release-build (preventing replay
// of older archives even when geth version strings match); identical binaries
// at the same build are allowed as a no-op re-check. Semver precedence is also
// checked as defense-in-depth.
func (s *setup) checkNotDowngrade(rel *release, sameBinary bool) error {
	if curBuild := s.installedBuild(); curBuild > 0 {
		if !rel.hasBuild {
			return fmt.Errorf("the downloaded release carries no release-build number while build %d is installed; refusing to downgrade", curBuild)
		}
		if rel.build < curBuild {
			return fmt.Errorf("the downloaded release (build %d) is older than the installed release (build %d); refusing to downgrade", rel.build, curBuild)
		}
		if rel.build == curBuild && !sameBinary {
			return fmt.Errorf("the downloaded release (build %d) is not newer than the installed release (build %d) and has a different binary; refusing to downgrade", rel.build, curBuild)
		}
	}
	if cur, ok := s.installedVersion(); ok && compareSemver(rel.version, cur) < 0 {
		return fmt.Errorf("the downloaded %s (%s) is older than the installed version (%s); refusing to downgrade", gethExeName, rel.version, cur)
	}
	return nil
}

func (s *setup) recordReleaseState(rel *release) error {
	if err := writeFileAtomic(s.versionPath(), []byte(rel.version.String()+"\n")); err != nil {
		return err
	}
	if rel.hasBuild && rel.build > 0 {
		if err := writeFileAtomic(s.buildPath(), []byte(strconv.FormatUint(rel.build, 10)+"\n")); err != nil {
			return err
		}
	}
	return nil
}

// fetchRelease downloads the release archive and its signature into work,
// checks the signature, and only then unpacks the archive. Every error means
// nothing was unpacked outside work.
func (s *setup) fetchRelease(work string) (*release, error) {
	asset := s.assetName()
	s.say("downloading %s", asset)
	archive, err := s.download(s.releaseURL+"/"+asset, maxArchiveSize)
	if err != nil {
		return nil, err
	}
	sig, err := s.download(s.releaseURL+"/"+asset+".sig", ed25519.SignatureSize)
	if err != nil {
		return nil, err
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("the signature of %s is not a %d-byte ed25519 signature", asset, ed25519.SignatureSize)
	}
	if len(s.key) != ed25519.PublicKeySize || !ed25519.Verify(s.key, archive, sig) {
		return nil, fmt.Errorf("the signature of %s does not match the release key", asset)
	}
	s.say("the release signature is valid")

	dir := filepath.Join(work, "release")
	if err := unpack(archive, dir); err != nil {
		return nil, fmt.Errorf("the release archive %s: %w", asset, err)
	}
	rel := &release{geth: filepath.Join(dir, gethExeName)}
	if fi, err := os.Lstat(rel.geth); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("the release archive %s holds no %s", asset, gethExeName)
	}
	if fi, err := os.Lstat(filepath.Join(dir, "genesis.json")); err == nil && fi.Mode().IsRegular() {
		rel.genesis = filepath.Join(dir, "genesis.json")
	}
	if rel.sum, err = fileSum(rel.geth); err != nil {
		return nil, err
	}
	if dash := filepath.Join(dir, dashExeName); isRegular(dash) {
		rel.dash = dash
		if rel.dashSum, err = fileSum(dash); err != nil {
			return nil, err
		}
	}
	if buildFile := filepath.Join(dir, "release-build"); isRegular(buildFile) {
		blob, err := os.ReadFile(buildFile)
		if err != nil {
			return nil, fmt.Errorf("could not read release-build in %s: %w", asset, err)
		}
		n, ok := parseReleaseBuild(blob)
		if !ok {
			return nil, fmt.Errorf("the release archive %s holds an invalid release-build", asset)
		}
		rel.build, rel.hasBuild = n, true
	}
	out, err := s.runGeth(rel.geth, "version")
	if err != nil {
		return nil, fmt.Errorf("the downloaded %s does not run on this computer: %v %s", gethExeName, err, lastLines(out))
	}
	ver, ok := parseGethVersion(out)
	if !ok {
		return nil, fmt.Errorf("could not read the version of the downloaded %s from: %s", gethExeName, lastLines(out))
	}
	rel.version = ver
	return rel, nil
}

// download returns the body of the https URL u, refusing one over limit
// bytes.
func (s *setup) download(u string, limit int64) ([]byte, error) {
	if parsed, err := url.Parse(u); err != nil || parsed.Scheme != "https" {
		return nil, fmt.Errorf("will not download %s, which is not an https URL", u)
	}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("could not download %s: %v", u, err)
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not download %s: %v", u, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("could not download %s: the server answered %s", u, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("could not download %s: %v", u, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("could not download %s: it is larger than %d bytes", u, limit)
	}
	return body, nil
}

// unpack unpacks the .tar.gz blob into the new directory dir. It takes only
// regular files and directories with plain relative names.
func unpack(blob []byte, dir string) error {
	gz, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		return errors.New("it cannot be read")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	var total int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.New("it cannot be read")
		}
		name, ok := memberName(hdr.Name)
		if !ok {
			return fmt.Errorf("it holds an unexpected entry: %q", hdr.Name)
		}
		if name == "." {
			continue
		}
		target := filepath.Join(dir, filepath.FromSlash(name))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			total += hdr.Size
			if hdr.Size < 0 || total > maxUnpacked {
				return errors.New("it unpacks to more than is plausible")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
			if err != nil {
				return fmt.Errorf("it cannot be unpacked: %v", err)
			}
			_, err = io.Copy(f, tr)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return fmt.Errorf("it cannot be unpacked: %v", err)
			}
		default:
			return fmt.Errorf("it holds an unexpected entry: %q is not a file or a directory", hdr.Name)
		}
	}
	// Reading to the end checks the gzip checksum.
	if _, err := io.Copy(io.Discard, gz); err != nil {
		return errors.New("it cannot be read")
	}
	return nil
}

// memberName returns the archive member name as a clean relative path, and
// false for one that could land outside the directory it is unpacked in or
// that Windows would read another way.
func memberName(name string) (string, bool) {
	if name == "" || strings.ContainsAny(name, "\\:\x00") || strings.HasPrefix(name, "/") {
		return "", false
	}
	clean := path.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return "", false
	}
	for _, part := range strings.Split(clean, "/") {
		if part == ".." || strings.HasSuffix(part, ".") && part != "." || strings.HasSuffix(part, " ") {
			return "", false
		}
	}
	return clean, true
}

// workDir makes the temporary directory of one run.
func (s *setup) workDir() (string, error) {
	work, err := os.MkdirTemp(s.workRoot, "ghost-setup-")
	if err != nil {
		return "", fmt.Errorf("could not make a temporary directory: %w", err)
	}
	return work, nil
}

func (s *setup) install() error {
	work, err := s.workDir()
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	rel, err := s.fetchRelease(work)
	if err != nil {
		return fmt.Errorf("%v; refusing to install. Nothing was installed", err)
	}
	threads, threadsChanged, err := s.minerThreads()
	if err != nil {
		return fmt.Errorf("%v; refusing to install. Nothing was installed", err)
	}
	first := !isFile(s.gethPath())
	if !first {
		have, err := fileSum(s.gethPath())
		sameBinary := err == nil && have == rel.sum
		if err := s.checkNotDowngrade(rel, sameBinary); err != nil {
			return fmt.Errorf("%v; refusing to install. Nothing was installed", err)
		}
	}
	dashboard := s.dashboard && rel.dash != ""
	if dashboard {
		if err := s.prepareDashboard(); err != nil {
			return fmt.Errorf("%v; refusing to install. Nothing was installed", err)
		}
	}

	for _, dir := range []string{s.binDir(), s.dataDir()} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("could not make %s: %w", dir, err)
		}
	}
	svc := s.service()
	// A node installed before runs the geth.exe about to be replaced.
	if pid, err := svc.Stop(); err != nil {
		return fmt.Errorf("could not stop the installed node to replace it: %w", err)
	} else if pid != 0 {
		s.say("stopped the installed node to replace it")
	}
	if err := installFile(rel.geth, s.gethPath()); err != nil {
		return fmt.Errorf("could not install %s: %w", gethExeName, err)
	}
	if err := s.recordReleaseState(rel); err != nil {
		return fmt.Errorf("could not record the installed release metadata: %w", err)
	}
	if err := installFile(s.self, s.setupPath()); err != nil {
		return fmt.Errorf("could not install %s: %w", setupExeName, err)
	}
	address, err := s.configure()
	if err != nil {
		return err
	}
	if err := s.initialise(rel); err != nil {
		return err
	}
	if err := s.applyThreads(threads, threadsChanged); err != nil {
		return err
	}
	if _, err := svc.Install(); err != nil {
		return fmt.Errorf("could not make the node start at login: %w", err)
	}
	if _, err := s.startNode(svc); err != nil {
		return err
	}
	if s.autoUpdate {
		if err := s.runKey.Set(updateValueName, s.updateCmd()); err != nil {
			return fmt.Errorf("could not schedule the daily update in the Run key: %w", err)
		}
	} else if err := s.runKey.Delete(updateValueName); err != nil {
		return fmt.Errorf("could not remove the daily update from the Run key: %w", err)
	}
	switch {
	case !s.dashboard:
		if err := s.removeDashboard(); err != nil {
			return err
		}
	case dashboard:
		if err := s.installDashboard(rel, work, first); err != nil {
			return err
		}
	}

	status := winsvc.JoinCommandLine(s.gethPath(), "service", "status", "--home", s.home)
	stop := winsvc.JoinCommandLine(s.gethPath(), "service", "stop", "--home", s.home)
	s.say("the node is installed in %s, running, syncing and mining", s.home)
	s.say("your mining address: %s", address)
	s.say("mining on %s; to change that, run the install line again with GHOST_MINE_THREADS set to the number of cores, such as: $env:GHOST_MINE_THREADS='2'; %s", s.threadsSummary(threads), installLine)
	s.say("check its status with: %s", status)
	s.say("follow its log with: Get-Content -Wait %s", winsvc.QuoteArg(svc.LogPath()))
	s.say("the Ghost web apps reach it at http://127.0.0.1:%d", s.httpPort)
	update := winsvc.JoinCommandLine(s.setupPath(), "--update")
	if s.autoUpdate {
		s.say("signed updates are checked daily at login; to update now run: %s", update)
	} else {
		s.say("automatic updates are off; to update run: %s", update)
	}
	s.say("stop it with: %s", stop)
	switch {
	case !s.dashboard:
		s.say("GHOST_NO_DASHBOARD=1: the node dashboard is not installed")
	case !dashboard:
		s.say("this release has no node dashboard")
	default:
		s.say("the node dashboard runs at %s", dashLink(s.dashboardPort()))
	}
	return nil
}

// startNode starts the node service and checks the node is still running a
// moment later.
func (s *setup) startNode(svc *winsvc.Service) (int, error) {
	pid, _, err := svc.Start()
	if err != nil {
		return 0, fmt.Errorf("could not start the node: %w", err)
	}
	s.sleep(startCheck)
	running, err := s.procs.Running(pid, svc.Exe)
	if err != nil {
		return 0, fmt.Errorf("could not check the node started: %w", err)
	}
	if !running {
		return 0, fmt.Errorf("the node did not start; see its log, %s", svc.LogPath())
	}
	return pid, nil
}

var (
	createdAddress = regexp.MustCompile(`(?m)^Public address of the key:\s*(0x[0-9a-fA-F]{40})\s*$`)
	configAddress  = regexp.MustCompile(`(?m)^Etherbase = "(0x[0-9a-fA-F]{40})"\r?$`)
)

// configure writes the config with a new mining address, unless there is
// one, and returns the mining address. An existing config gets corsLine as its
// HTTPCors line.
func (s *setup) configure() (string, error) {
	config := s.configPath()
	if blob, err := os.ReadFile(config); err == nil {
		s.say("keeping the existing config %s", config)
		if _, err := s.setWebOrigins(); err != nil {
			return "", err
		}
		if m := configAddress.FindSubmatch(blob); m != nil {
			return string(m[1]), nil
		}
		return "(the existing config names none)", nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("could not read the config: %w", err)
	}
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", fmt.Errorf("could not make a password for the mining key: %w", err)
	}
	if err := os.WriteFile(s.password(), []byte(hex.EncodeToString(secret[:])+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("could not write the password of the mining key: %w", err)
	}
	out, err := s.runGeth(s.gethPath(), "--datadir", s.dataDir(), "account", "new", "--password", s.password())
	if err != nil {
		return "", fmt.Errorf("could not create the mining key: %v %s", err, lastLines(out))
	}
	m := createdAddress.FindSubmatch(out)
	if m == nil {
		return "", fmt.Errorf("could not read the new mining address from: %s", lastLines(out))
	}
	address := string(m[1])

	var b strings.Builder
	fmt.Fprintf(&b, "# The Ghost node's config, written by ghost-setup. The node mines to Etherbase,\n")
	fmt.Fprintf(&b, "# whose key is in the keystore of DataDir, locked with the password in\n")
	fmt.Fprintf(&b, "# %s. Its HTTP RPC listens on this computer only,\n# for the Ghost web apps.\n\n", s.password())
	fmt.Fprintf(&b, "[Eth.Miner]\nEtherbase = %q\n\n", address)
	dataDir, err := tomlString(s.dataDir())
	if err != nil {
		return "", err
	}
	fmt.Fprintf(&b, "[Node]\nDataDir = %s\nHTTPHost = \"127.0.0.1\"\nHTTPPort = %d\n", dataDir, s.httpPort)
	fmt.Fprintf(&b, "HTTPModules = [\"eth\", \"net\", \"web3\", \"ghost\"]\n%s\n", corsLine())
	if err := writeFileAtomic(config, []byte(b.String())); err != nil {
		return "", fmt.Errorf("could not write the config: %w", err)
	}
	return address, nil
}

// setWebOrigins rewrites the config's HTTPCors line to corsLine when it is
// another, keeping every other line and the line endings, so a node installed
// before the web apps moved lets them in at their current addresses. A config
// with no HTTPCors line is left as it is. It reports whether it rewrote the
// config.
func (s *setup) setWebOrigins() (bool, error) {
	config := s.configPath()
	blob, err := os.ReadFile(config)
	if err != nil {
		return false, fmt.Errorf("could not read the config: %w", err)
	}
	moved := configCors.ReplaceAllLiteral(blob, []byte(corsLine()))
	if bytes.Equal(moved, blob) {
		return false, nil
	}
	if err := writeFileAtomic(config, moved); err != nil {
		return false, fmt.Errorf("could not rewrite the web app origins of the config: %w", err)
	}
	s.say("the config %s now lets the Ghost web apps reach the node from their current addresses", config)
	return true, nil
}

// initialise writes the genesis of the release's network into a new data
// directory. A release with the network built in has no genesis.json.
func (s *setup) initialise(rel *release) error {
	if rel.genesis == "" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(s.dataDir(), "geth", "chaindata")); err == nil {
		return nil
	}
	if out, err := s.runGeth(s.gethPath(), "--datadir", s.dataDir(), "init", rel.genesis); err != nil {
		return fmt.Errorf("could not initialise the chain: %v %s", err, lastLines(out))
	}
	return nil
}

// update installs the latest release over the installed node and restarts
// it, keeping the previous geth.exe until the new one runs. daily makes it
// check at most once a day.
func (s *setup) update(daily bool) error {
	if !isFile(s.gethPath()) || !isFile(s.configPath()) {
		return fmt.Errorf("there is no Ghost node installed in %s to update; install one with: %s", s.home, installLine)
	}
	if daily {
		if s.checkedRecently() {
			return nil
		}
		// A check that fails is not retried until tomorrow either.
		if err := writeFileAtomic(s.stampPath(), []byte(s.now().UTC().Format(time.RFC3339)+"\n")); err != nil {
			return fmt.Errorf("could not record the update check: %w", err)
		}
	}
	work, err := s.workDir()
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	rel, err := s.fetchRelease(work)
	if err != nil {
		return fmt.Errorf("%v; refusing to update. Nothing was changed, and the running node was left alone", err)
	}
	have, err := fileSum(s.gethPath())
	if err != nil {
		return err
	}
	if err := s.checkNotDowngrade(rel, have == rel.sum); err != nil {
		return fmt.Errorf("%v. Nothing was changed, and the running node was left alone", err)
	}
	threads, threadsChanged, err := s.minerThreads()
	if err != nil {
		return fmt.Errorf("%v; refusing to update. Nothing was changed, and the running node was left alone", err)
	}
	if err := s.applyThreads(threads, threadsChanged); err != nil {
		return err
	}
	corsChanged, err := s.setWebOrigins()
	if err != nil {
		return err
	}
	svc := s.service()
	if have == rel.sum {
		s.say("the node is up to date")
		if threadsChanged || corsChanged {
			// A node installed before the number of cores was set mines
			// on them all, and one whose web app origins moved allows the
			// old ones only, until it starts again.
			if _, err := svc.Stop(); err != nil {
				return fmt.Errorf("could not stop the node to restart it on %s: %w", s.threadsSummary(threads), err)
			}
			if _, err := s.startNode(svc); err != nil {
				return err
			}
			s.say("restarted the node to mine on %s", s.threadsSummary(threads))
		}
		s.say("mining on %s", s.threadsSummary(threads))
		return s.updateDashboard(rel)
	}

	if _, err := svc.Stop(); err != nil {
		return fmt.Errorf("could not stop the node to update it: %w; nothing was changed", err)
	}
	geth, previous := s.gethPath(), s.gethPath()+".previous"
	if err := copyFile(geth, previous); err != nil {
		os.Remove(previous)
		s.startNode(svc)
		return fmt.Errorf("could not keep the previous %s: %w; nothing was changed", gethExeName, err)
	}
	if err := installFile(rel.geth, geth); err != nil {
		os.Remove(previous)
		s.startNode(svc)
		return fmt.Errorf("could not install the new %s: %w; nothing was changed", gethExeName, err)
	}
	_, startErr := s.startNode(svc)
	if startErr == nil {
		os.Remove(previous)
		_ = s.recordReleaseState(rel)
		s.say("updated the node to the latest release and restarted it")
		s.say("mining on %s", s.threadsSummary(threads))
		return s.updateDashboard(rel)
	}
	svc.Stop()
	if err := os.Rename(previous, geth); err != nil {
		return fmt.Errorf("the updated node did not start (%v), and the previous %s could not be put back: %v; it is %s", startErr, gethExeName, err, previous)
	}
	if _, err := s.startNode(svc); err != nil {
		return fmt.Errorf("the updated node did not start (%v), so the previous %s was put back, but it did not start either: %v", startErr, gethExeName, err)
	}
	return fmt.Errorf("the updated node did not start (%v), so the previous %s was put back and restarted", startErr, gethExeName)
}

// checkedRecently reports whether the daily update checked less than a day
// ago.
func (s *setup) checkedRecently() bool {
	blob, err := os.ReadFile(s.stampPath())
	if err != nil {
		return false
	}
	last, err := time.Parse(time.RFC3339, strings.TrimSpace(string(blob)))
	if err != nil {
		return false
	}
	since := s.now().Sub(last)
	return since >= 0 && since < updateInterval
}

// tomlString returns s as a TOML basic string.
func tomlString(s string) (string, error) {
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return "", fmt.Errorf("the path %q holds a control character", s)
		}
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`, nil
}

func isFile(name string) bool {
	fi, err := os.Stat(name)
	return err == nil && fi.Mode().IsRegular()
}

// isRegular reports whether name is a regular file and not a link to one.
func isRegular(name string) bool {
	fi, err := os.Lstat(name)
	return err == nil && fi.Mode().IsRegular()
}

func fileSum(name string) ([32]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return [32]byte{}, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return [32]byte{}, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// installFile copies src over dst through a new file renamed into place. A
// src that is dst already is left as it is.
func installFile(src, dst string) error {
	if a, err := os.Stat(src); err == nil {
		if b, err := os.Stat(dst); err == nil && os.SameFile(a, b) {
			return nil
		}
	}
	tmp := dst + ".new"
	if err := copyFile(src, tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if serr := out.Sync(); err == nil {
		err = serr
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

func writeFileAtomic(name string, data []byte) error {
	tmp := name + ".new"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, name); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// lastLines returns the last lines of a command's output, for an error.
func lastLines(out []byte) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) > 3 {
		lines = lines[len(lines)-3:]
	}
	return strings.TrimSpace(strings.Join(lines, " "))
}
