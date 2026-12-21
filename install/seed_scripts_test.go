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

//go:build linux

package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	seedUpdateScript = "seed/ghost-seed-update.sh"
	chainFreshScript = "seed/ghost-chain-fresh.sh"
)

func TestSeedScriptsSyntaxAndLint(t *testing.T) {
	scripts := []string{seedUpdateScript, chainFreshScript}
	for _, script := range scripts {
		cmd := exec.Command("bash", "-n", script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("bash -n %s failed: %v\n%s", script, err, out)
		}
	}

	if sc, err := exec.LookPath("shellcheck"); err == nil {
		for _, script := range scripts {
			cmd := exec.Command(sc, script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("shellcheck %s failed: %v\n%s", script, err, out)
			}
		}
	}
}

func TestSeedUpdatePinnedKeyMatchesRepo(t *testing.T) {
	pubPEM, err := os.ReadFile("release-key.pub")
	if err != nil {
		t.Fatalf("read release-key.pub: %v", err)
	}
	var keyB64 string
	for _, line := range strings.Split(string(pubPEM), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "-----") {
			keyB64 = line
			break
		}
	}
	if keyB64 == "" {
		t.Fatal("could not find base64 key line in release-key.pub")
	}

	scriptBytes, err := os.ReadFile(seedUpdateScript)
	if err != nil {
		t.Fatalf("read %s: %v", seedUpdateScript, err)
	}
	want := fmt.Sprintf(`KEY_B64="${GHOST_SEED_KEY_B64:-%s}"`, keyB64)
	if !strings.Contains(string(scriptBytes), want) {
		t.Fatalf("%s does not pin release-key.pub default %q", seedUpdateScript, want)
	}
}

func TestSeedParseTagAndDowngradeProtection(t *testing.T) {
	absScript, err := filepath.Abs(seedUpdateScript)
	if err != nil {
		t.Fatal(err)
	}

	parseCases := []struct {
		tag    string
		wantOK bool
		want   string
	}{
		{tag: "v0.0.1", wantOK: true, want: "semver 1"},
		{tag: "v0.1.0", wantOK: true, want: "semver 1000"},
		{tag: "v1.2.3", wantOK: true, want: "semver 1002003"},
		{tag: "v10.20.30", wantOK: true, want: "semver 10020030"},
		{tag: "v999.999.999", wantOK: true, want: "semver 999999999"},
		{tag: "v0.0.0", wantOK: false},
		{tag: "v01.2.3", wantOK: false},
		{tag: "v1.02.3", wantOK: false},
		{tag: "v1.2.03", wantOK: false},
		{tag: "v1.2", wantOK: false},
		{tag: "v1.2.3-rc1", wantOK: false},
		{tag: "v1000.0.0", wantOK: false},
		{tag: "1.2.3", wantOK: false},
		{tag: "build-42-0123456789ab", wantOK: true, want: "legacy 42"},
		{tag: "build-0-abcdef012345", wantOK: true, want: "legacy 0"},
		{tag: "build-42-short", wantOK: false},
		{tag: "build-42-ABCDEF012345", wantOK: false},
		{tag: "build-abc-0123456789ab", wantOK: false},
		{tag: "", wantOK: false},
	}

	for _, tc := range parseCases {
		t.Run("parse_"+tc.tag, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", `source "$1"; parse_tag "$2"`, "_", absScript, tc.tag)
			out, err := cmd.CombinedOutput()
			got := strings.TrimSpace(string(out))
			if tc.wantOK {
				if err != nil {
					t.Fatalf("parse_tag(%q) failed: %v (out=%q)", tc.tag, err, got)
				}
				if got != tc.want {
					t.Fatalf("parse_tag(%q) = %q, want %q", tc.tag, got, tc.want)
				}
			} else if err == nil {
				t.Fatalf("parse_tag(%q) succeeded with %q, want failure", tc.tag, got)
			}
		})
	}

	downgradeCases := []struct {
		name      string
		installed string
		candidate string
		wantAllow bool
	}{
		{name: "fresh_install_semver", installed: "", candidate: "v0.1.0", wantAllow: true},
		{name: "fresh_install_legacy", installed: "", candidate: "build-5-0123456789ab", wantAllow: true},
		{name: "same_semver", installed: "v1.2.3", candidate: "v1.2.3", wantAllow: true},
		{name: "semver_upgrade_patch", installed: "v1.2.3", candidate: "v1.2.4", wantAllow: true},
		{name: "semver_upgrade_minor", installed: "v1.2.3", candidate: "v1.3.0", wantAllow: true},
		{name: "semver_upgrade_major", installed: "v1.2.3", candidate: "v2.0.0", wantAllow: true},
		{name: "semver_downgrade_patch", installed: "v1.2.3", candidate: "v1.2.2", wantAllow: false},
		{name: "semver_downgrade_minor", installed: "v1.2.0", candidate: "v1.1.9", wantAllow: false},
		{name: "semver_downgrade_major", installed: "v2.0.0", candidate: "v1.9.9", wantAllow: false},
		{name: "legacy_to_semver_upgrade", installed: "build-999-0123456789ab", candidate: "v0.0.1", wantAllow: true},
		{name: "semver_to_legacy_refused", installed: "v0.0.1", candidate: "build-999999-0123456789ab", wantAllow: false},
		{name: "legacy_upgrade", installed: "build-10-0123456789ab", candidate: "build-11-fedcba987654", wantAllow: true},
		{name: "legacy_downgrade_refused", installed: "build-11-fedcba987654", candidate: "build-10-0123456789ab", wantAllow: false},
		{name: "invalid_candidate_refused", installed: "v1.0.0", candidate: "v0.0.0", wantAllow: false},
	}

	for _, tc := range downgradeCases {
		t.Run("downgrade_"+tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", "-c", `source "$1"; check_not_downgrade "$2" "$3"`, "_", absScript, tc.installed, tc.candidate)
			out, err := cmd.CombinedOutput()
			if tc.wantAllow && err != nil {
				t.Fatalf("check_not_downgrade(%q, %q) failed: %v (out=%q)", tc.installed, tc.candidate, err, string(out))
			}
			if !tc.wantAllow && err == nil {
				t.Fatalf("check_not_downgrade(%q, %q) allowed downgrade, want refusal", tc.installed, tc.candidate)
			}
		})
	}
}

type seedHarness struct {
	t           *testing.T
	root        string
	binDir      string
	gethPath    string
	stateFile   string
	dataDir     string
	lockFile    string
	procDir     string
	simDir      string
	mockBin     string
	keyFile     string
	keyB64      string
	rootSigner  *signer
	caFile      string
	gitRepo     string
	server      *httptest.Server
	privKey     ed25519.PrivateKey
	units       []string
	oldGenesis  string
	newGenesis  string
	oldCommit   string
	newCommit   string
	releaseTag  string
	releaseFile map[string][]byte
}

func newSeedHarness(t *testing.T, units []string, releaseTag string, releaseBuild string) *seedHarness {
	t.Helper()
	for _, tool := range []string{"bash", "curl", "openssl", "git", "tar", "flock", "timeout", "comm", "sha256sum", "stat", "readlink"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("seed script tests require %s: %v", tool, err)
		}
	}

	root := t.TempDir()
	h := &seedHarness{
		t:           t,
		root:        root,
		binDir:      filepath.Join(root, "opt", "bin"),
		stateFile:   filepath.Join(root, "opt", "RELEASE"),
		dataDir:     filepath.Join(root, "var", "lib"),
		lockFile:    filepath.Join(root, "run", "ghost-seed-update.lock"),
		procDir:     filepath.Join(root, "proc"),
		simDir:      filepath.Join(root, "sim"),
		mockBin:     filepath.Join(root, "mockbin"),
		keyFile:     filepath.Join(root, "etc", "release-key.pub"),
		caFile:      filepath.Join(root, "etc", "ca.pem"),
		units:       units,
		oldGenesis:  "0x" + strings.Repeat("11", 32),
		newGenesis:  "0x" + strings.Repeat("22", 32),
		oldCommit:   strings.Repeat("a", 40),
		releaseTag:  releaseTag,
		releaseFile: make(map[string][]byte),
	}
	h.gethPath = filepath.Join(h.binDir, "geth")

	for _, dir := range []string{h.binDir, filepath.Dir(h.stateFile), h.dataDir, filepath.Dir(h.lockFile), h.procDir, h.simDir, h.mockBin, filepath.Dir(h.keyFile)} {
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
	}

	// Generate ephemeral ed25519 release signing keypair.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h.privKey = priv
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	h.keyB64 = base64.StdEncoding.EncodeToString(pubDER)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	h.writeFile(h.keyFile, pubPEM, 0644)
	h.rootSigner = newSigner(t)
	h.writeFile(filepath.Join(h.root, "update-root.pub"), []byte(h.rootSigner.pem(t)), 0644)
	h.writeFile(filepath.Join(h.root, "ghost-verify"), builtVerifier(t), 0755)

	// Create local bare git repo with the release tag pointing to a real commit.
	h.gitRepo, h.newCommit = h.createGitRepoWithTag(releaseTag)

	// Install the initial "old" geth executable.
	h.writeFile(h.gethPath, []byte(h.makeFakeGethScript(h.oldCommit, "OLD_GETH")), 0755)

	// Set up mock `id` (reports uid 0) and mock `systemctl`.
	h.writeFile(filepath.Join(h.mockBin, "id"), []byte("#!/bin/bash\nif [ \"${1:-}\" = \"-u\" ]; then echo 0; else /usr/bin/id \"$@\"; fi\n"), 0755)
	h.writeFile(filepath.Join(h.mockBin, "systemctl"), []byte(h.makeFakeSystemctlScript()), 0755)

	// Initialize each unit's datadir, proc entry, and sim state.
	now := fmt.Sprintf("%d", time.Now().Unix()-10)
	for i, u := range units {
		name := strings.TrimSuffix(u, ".service")
		dd := h.unitDatadir(name)
		cd := filepath.Join(dd, "geth", "chaindata")
		if err := os.MkdirAll(cd, 0755); err != nil {
			t.Fatal(err)
		}
		h.writeFile(filepath.Join(cd, "OLD_CHAIN_MARKER"), []byte("old-chain-"+name+"\n"), 0644)

		pid := fmt.Sprintf("%d", 1000+i)
		pdir := filepath.Join(h.procDir, pid)
		if err := os.MkdirAll(pdir, 0755); err != nil {
			t.Fatal(err)
		}
		// Point initial exe to a stale path (simulating the unlinked old geth binary).
		if err := os.Symlink(h.gethPath+" (deleted)", filepath.Join(pdir, "exe")); err != nil {
			t.Fatal(err)
		}

		udir := filepath.Join(h.simDir, name)
		if err := os.MkdirAll(udir, 0755); err != nil {
			t.Fatal(err)
		}
		h.writeFile(filepath.Join(udir, "active"), []byte("1\n"), 0644)
		h.writeFile(filepath.Join(udir, "pid"), []byte(pid+"\n"), 0644)
		h.writeFile(filepath.Join(udir, "restarts"), []byte("0\n"), 0644)
		h.writeFile(filepath.Join(udir, "genesis"), []byte(h.oldGenesis+"\n"), 0644)
		h.writeFile(filepath.Join(udir, "block"), []byte("42\n"), 0644)
		h.writeFile(filepath.Join(udir, "timestamp"), []byte(now+"\n"), 0644)
		h.writeFile(filepath.Join(udir, "peers"), []byte("2\n"), 0644)
	}

	// Build signed release artifacts for the new geth.
	h.buildReleaseArtifacts(releaseTag, releaseBuild)

	// Start TLS server serving /releases/latest and /releases/download/<tag>/*.
	h.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/releases/latest" {
			w.Header().Set("Location", h.server.URL+"/releases/tag/"+h.releaseTag)
			w.WriteHeader(http.StatusFound)
			return
		}
		prefix := "/releases/download/" + h.releaseTag + "/"
		if strings.HasPrefix(r.URL.Path, prefix) {
			name := strings.TrimPrefix(r.URL.Path, prefix)
			if data, ok := h.releaseFile[name]; ok {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(data)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(h.server.Close)

	// Export the test TLS server's certificate as PEM for curl --cacert.
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.server.Certificate().Raw})
	h.writeFile(h.caFile, certPEM, 0644)

	return h
}

func (h *seedHarness) unitDatadir(name string) string {
	if strings.HasPrefix(name, "ghost-seed@") {
		return filepath.Join(h.dataDir, "seed"+strings.TrimPrefix(name, "ghost-seed@"))
	}
	return filepath.Join(h.dataDir, "miner")
}

func (h *seedHarness) writeFile(path string, content []byte, mode os.FileMode) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, content, mode); err != nil {
		h.t.Fatal(err)
	}
}

func (h *seedHarness) createGitRepoWithTag(tag string) (string, string) {
	h.t.Helper()
	bare := filepath.Join(h.root, "repo.git")
	work := filepath.Join(h.root, "repo-work")
	runGit := func(dir string, args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			h.t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if err := os.MkdirAll(bare, 0755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.MkdirAll(work, 0755); err != nil {
		h.t.Fatal(err)
	}
	runGit(bare, "init", "--bare")
	runGit(work, "init")
	h.writeFile(filepath.Join(work, "README.txt"), []byte("release "+tag+"\n"), 0644)
	runGit(work, "add", "README.txt")
	runGit(work, "commit", "-m", "release "+tag)
	commit := runGit(work, "rev-parse", "HEAD")
	runGit(work, "tag", "-a", tag, "-m", "release "+tag)
	runGit(work, "push", bare, "refs/tags/"+tag)
	return "file://" + bare, commit
}

func (h *seedHarness) buildReleaseArtifacts(tag, releaseBuild string) {
	h.t.Helper()
	platform := "linux-amd64"
	asset := "ghost-node-" + platform + ".tar.gz"
	verifierName := "ghost-verify-" + platform

	// Build fake new geth tarball.
	newGeth := []byte(h.makeFakeGethScript(h.newCommit, "NEW_GETH"))
	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name: "geth",
		Mode: 0755,
		Size: int64(len(newGeth)),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		h.t.Fatal(err)
	}
	if _, err := tw.Write(newGeth); err != nil {
		h.t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		h.t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		h.t.Fatal(err)
	}
	archiveBytes := tarBuf.Bytes()
	archiveSig := ed25519.Sign(h.privKey, archiveBytes)
	archiveSum := seedSHA256Hex(archiveBytes)

	// Build fake ghost-verify binary that verifies ed25519 signatures via openssl.
	verifierBytes := []byte(`#!/bin/bash
set -euo pipefail
openssl pkeyutl -verify -pubin -inkey "$1" -rawin -in "$2" -sigfile "$3" >/dev/null 2>&1
`)
	verifierSum := seedSHA256Hex(verifierBytes)

	// Build signed install.sh pinning key, build number (for semver), verifier hash, and archive hash.
	var installBuf strings.Builder
	installBuf.WriteString("#!/bin/sh\n")
	if releaseBuild != "" {
		fmt.Fprintf(&installBuf, "release_build=%s\n", releaseBuild)
	}
	fmt.Fprintf(&installBuf, "update_root=%s\nupdate_issued=%d\n", strings.Split(h.rootSigner.pem(h.t), "\n")[1], time.Now().Unix()-60)
	fmt.Fprintf(&installBuf, "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----\n", h.keyB64)
	fmt.Fprintf(&installBuf, "%s %s\n", platform, verifierSum)
	fmt.Fprintf(&installBuf, "%s %s\n", asset, archiveSum)
	installBytes := []byte(installBuf.String())
	installSig := ed25519.Sign(h.privKey, installBytes)

	sumsBytes := []byte(fmt.Sprintf("%s  %s\n%s  %s\n", archiveSum, asset, verifierSum, verifierName))

	h.releaseFile["install.sh"] = installBytes
	h.releaseFile["install.sh.sig"] = installSig
	h.releaseFile["install.sh.root.sig"] = h.rootSigner.sign(installBytes)
	h.releaseFile[verifierName] = verifierBytes
	h.releaseFile[asset] = archiveBytes
	h.releaseFile[asset+".sig"] = archiveSig
	h.releaseFile["SHA256SUMS"] = sumsBytes
}

func (h *seedHarness) makeFakeGethScript(commit, marker string) string {
	return fmt.Sprintf(`#!/bin/bash
# %s
set -euo pipefail
SIM_DIR=%q
if [ "${1:-}" = "version" ]; then
	echo "Geth"
	echo "Version: 1.15.0-stable"
	echo "Git Commit: %s"
	exit 0
fi
if [ "${1:-}" = "attach" ]; then
	exec_expr=""
	ipc=""
	shift
	while [ "$#" -gt 0 ]; do
		case "$1" in
		--exec) exec_expr="$2"; shift 2 ;;
		*) ipc="$1"; shift ;;
		esac
	done
	unit_dir=$(basename "$(dirname "$ipc")")
	case "$unit_dir" in
	seed*) uname="ghost-seed@${unit_dir#seed}" ;;
	miner) uname="ghost-miner" ;;
	*) exit 1 ;;
	esac
	udir="$SIM_DIR/$uname"
	[ -f "$udir/ipc_fail" ] && exit 1
	[ "$(cat "$udir/active" 2>/dev/null || echo 0)" = 1 ] || exit 1
	gen=$(cat "$udir/genesis")
	blk=$(cat "$udir/block")
	ts=$(cat "$udir/timestamp")
	peers=$(cat "$udir/peers")
	if [ -f "$SIM_DIR/offline" ]; then peers=0; fi
	if [ "$exec_expr" = "eth.getBlock(0).hash" ]; then
		printf '"%%s"\n' "$gen"
	elif [[ "$exec_expr" == *"admin.peers.length"* ]]; then
		printf '"%%s %%s %%s %%s"\n' "$gen" "$blk" "$ts" "$peers"
	else
		printf '"%%s %%s %%s"\n' "$gen" "$blk" "$ts"
	fi
	exit 0
fi
exit 1
`, marker, h.simDir, commit)
}

func (h *seedHarness) makeFakeSystemctlScript() string {
	var seedLines, minerLines []string
	for _, u := range h.units {
		full := u
		if !strings.HasSuffix(full, ".service") {
			full += ".service"
		}
		if strings.HasPrefix(full, "ghost-seed@") {
			seedLines = append(seedLines, full+" loaded active running Ghost seed")
		} else if full == "ghost-miner.service" {
			minerLines = append(minerLines, full+" loaded active running Ghost miner")
		}
	}
	return fmt.Sprintf(`#!/bin/bash
set -euo pipefail
SIM_DIR=%q
DATA_DIR=%q
PROC_DIR=%q
GETH_PATH=%q
OLD_GEN=%q
NEW_GEN=%q

strip_svc() { printf '%%s\n' "${1%%.service}"; }
datadir_of() {
	case "$1" in
	ghost-seed@*) printf '%%s/seed%%s\n' "$DATA_DIR" "${1#ghost-seed@}" ;;
	ghost-miner) printf '%%s/miner\n' "$DATA_DIR" ;;
	esac
}

cmd="${1:-}"
shift || true
case "$cmd" in
list-units)
	pat="${@: -1}"
	case "$pat" in
	'ghost-seed@*.service')
		cat <<'EOF'
%sEOF
		;;
	'ghost-miner.service')
		cat <<'EOF'
%sEOF
		;;
	esac
	exit 0
	;;
is-enabled)
	u=$(strip_svc "${@: -1}")
	[ -d "$SIM_DIR/$u" ]
	exit $?
	;;
is-active)
	u=$(strip_svc "${@: -1}")
	[ "$(cat "$SIM_DIR/$u/active" 2>/dev/null || echo 0)" = 1 ]
	exit $?
	;;
show)
	prop=""
	unit=""
	while [ "$#" -gt 0 ]; do
		case "$1" in
		-p) prop="$2"; shift 2 ;;
		--value) shift ;;
		*) unit="$1"; shift ;;
		esac
	done
	u=$(strip_svc "$unit")
	case "$prop" in
	MainPID) cat "$SIM_DIR/$u/pid" 2>/dev/null || echo 0 ;;
	NRestarts) cat "$SIM_DIR/$u/restarts" 2>/dev/null || echo 0 ;;
	*) exit 1 ;;
	esac
	exit 0
	;;
stop)
	u=$(strip_svc "$1")
	echo "stop $1" >>"$SIM_DIR/actions.log"
	echo 0 >"$SIM_DIR/$u/active"
	exit 0
	;;
start)
	u=$(strip_svc "$1")
	echo "start $1" >>"$SIM_DIR/actions.log"
	echo 1 >"$SIM_DIR/$u/active"
	pid=$(cat "$SIM_DIR/$u/pid")
	ln -sfn "$GETH_PATH" "$PROC_DIR/$pid/exe"
	rm -f "$SIM_DIR/$u/ipc_fail"
	echo 0 >"$SIM_DIR/$u/restarts"
	if grep -q "OLD_GETH" "$GETH_PATH" 2>/dev/null; then
		echo "$OLD_GEN" >"$SIM_DIR/$u/genesis"
		echo 42 >"$SIM_DIR/$u/block"
		date +%%s >"$SIM_DIR/$u/timestamp"
		echo 2 >"$SIM_DIR/$u/peers"
	fi
	exit 0
	;;
restart)
	u=$(strip_svc "$1")
	echo "restart $1" >>"$SIM_DIR/actions.log"
	echo 1 >"$SIM_DIR/$u/active"
	pid=$(cat "$SIM_DIR/$u/pid")
	ln -sfn "$GETH_PATH" "$PROC_DIR/$pid/exe"
	scenario=$(cat "$SIM_DIR/scenario" 2>/dev/null || echo "normal")
	dd=$(datadir_of "$u")
	if grep -q "NEW_GETH" "$GETH_PATH" 2>/dev/null; then
		case "$scenario" in
		unexpected_reset)
			if [ "$u" = "ghost-seed@1" ]; then
				mv "$dd/geth/chaindata" "$dd/geth/chaindata.old-20261129T000000Z"
				mkdir -p "$dd/geth/chaindata"
				echo "failed-new-chain" >"$dd/geth/chaindata/NEW_FAILED_MARKER"
				echo "$NEW_GEN" >"$SIM_DIR/$u/genesis"
				echo 0 >"$SIM_DIR/$u/block"
				date +%%s >"$SIM_DIR/$u/timestamp"
				echo 0 >"$SIM_DIR/$u/peers"
			fi
			;;
		fail_first)
			if [ "$u" = "ghost-seed@1" ]; then exit 1; fi
			;;
		late_crash)
			if [ "$u" = "ghost-seed@2" ]; then
				echo 0 >"$SIM_DIR/ghost-seed@1/active"
				echo 3 >"$SIM_DIR/ghost-seed@1/restarts"
			fi
			;;
		crash_ipc)
			if [ "$u" = "ghost-seed@2" ]; then
				touch "$SIM_DIR/$u/ipc_fail"
				echo 3 >"$SIM_DIR/$u/restarts"
			fi
			;;
		allow_reset_cluster)
			mv "$dd/geth/chaindata" "$dd/geth/chaindata.old-20261129T000000Z"
			mkdir -p "$dd/geth/chaindata"
			echo "new-reset-chain-$u" >"$dd/geth/chaindata/NEW_CHAIN_MARKER"
			echo "$NEW_GEN" >"$SIM_DIR/$u/genesis"
			echo 0 >"$SIM_DIR/$u/block"
			date +%%s >"$SIM_DIR/$u/timestamp"
			echo 0 >"$SIM_DIR/$u/peers"
			touch "$SIM_DIR/$u/on_new_genesis"
			if [ -f "$SIM_DIR/ghost-seed@1/on_new_genesis" ] && [ -f "$SIM_DIR/ghost-seed@2/on_new_genesis" ] && [ -f "$SIM_DIR/ghost-miner/on_new_genesis" ]; then
				now=$(date +%%s)
				for n in ghost-seed@1 ghost-seed@2 ghost-miner; do
					echo 2 >"$SIM_DIR/$n/block"
					echo "$now" >"$SIM_DIR/$n/timestamp"
					echo 2 >"$SIM_DIR/$n/peers"
				done
			fi
			;;
		normal)
			date +%%s >"$SIM_DIR/$u/timestamp"
			echo 43 >"$SIM_DIR/$u/block"
			echo 2 >"$SIM_DIR/$u/peers"
			;;
		esac
	fi
	exit 0
	;;
esac
echo "unexpected systemctl call: $cmd $*" >&2
exit 1
`, h.simDir, h.dataDir, h.procDir, h.gethPath, h.oldGenesis, h.newGenesis,
		joinLines(seedLines), joinLines(minerLines))
}

func joinLines(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

func seedSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (h *seedHarness) env(extra ...string) []string {
	basePath := h.mockBin + ":" + os.Getenv("PATH")
	env := []string{
		"PATH=" + basePath,
		"GHOST_SEED_PATH=" + basePath,
		"GHOST_SEED_REPO=" + h.server.URL,
		"GHOST_SEED_GIT_REPO=" + h.gitRepo,
		"GHOST_SEED_CA_FILE=" + h.caFile,
		"GHOST_SEED_KEY=" + h.keyFile,
		"GHOST_SEED_UPDATE_ROOT=" + filepath.Join(h.root, "update-root.pub"),
		"GHOST_SEED_AUTHORIZER=" + filepath.Join(h.root, "ghost-verify"),
		"GHOST_SEED_KEY_B64=" + h.keyB64,
		"GHOST_SEED_BIN=" + h.binDir,
		"GHOST_SEED_GETH=" + h.gethPath,
		"GHOST_SEED_STATE=" + h.stateFile,
		"GHOST_SEED_DATA=" + h.dataDir,
		"GHOST_SEED_LOCK=" + h.lockFile,
		"GHOST_SEED_PLATFORM=linux-amd64",
		"GHOST_SEED_PROC=" + h.procDir,
		"GHOST_SEED_WAIT_IPC_ATTEMPTS=4",
		"GHOST_SEED_WAIT_IPC_INTERVAL=0",
		"GHOST_SEED_WAIT_BACK_ATTEMPTS=4",
		"GHOST_SEED_WAIT_BACK_INTERVAL=0",
		"GHOST_SEED_ALLOW_RESET_WAIT=5",
		"GHOST_SEED_RESET_WAIT_INTERVAL=0",
		"GHOST_SEED_GIT_RETRY_SLEEP=0",
		"GHOST_CHAIN_MAX_AGE=300",
	}
	return append(env, extra...)
}

func (h *seedHarness) runUpdater(args ...string) (string, int) {
	h.t.Helper()
	cmd := exec.Command("bash", append([]string{seedUpdateScript}, args...)...)
	cmd.Env = h.env()
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			h.t.Fatalf("run %s: %v", seedUpdateScript, err)
		}
	}
	return string(out), code
}

func (h *seedHarness) runFresh(unitsStr string, extra ...string) (string, int) {
	h.t.Helper()
	cmd := exec.Command("bash", chainFreshScript)
	cmd.Env = h.env(append([]string{"GHOST_SEED_UNITS=" + unitsStr}, extra...)...)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			h.t.Fatalf("run %s: %v", chainFreshScript, err)
		}
	}
	return string(out), code
}

func TestSeedUpdateRollbackOnUnexpectedResetWithoutFlag(t *testing.T) {
	h := newSeedHarness(t, []string{"ghost-seed@1", "ghost-seed@2", "ghost-miner"}, "v0.2.0", "2000")
	h.writeFile(h.stateFile, []byte("v0.1.0\n"), 0644)
	h.writeFile(filepath.Join(h.simDir, "scenario"), []byte("unexpected_reset\n"), 0644)

	out, code := h.runUpdater()
	if code == 0 {
		t.Fatalf("expected non-zero exit when genesis reset happens without --allow-reset\noutput:\n%s", out)
	}
	if !strings.Contains(out, "--allow-reset") {
		t.Fatalf("expected output to instruct --allow-reset, got:\n%s", out)
	}
	if !strings.Contains(out, "rolling back to previous geth") {
		t.Fatalf("expected rollback log, got:\n%s", out)
	}

	// Restore through a copy and preserve the verified backup through recovery.
	gethBytes, err := os.ReadFile(h.gethPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gethBytes), "OLD_GETH") {
		t.Fatalf("expected old geth to be restored after rollback, got:\n%s", gethBytes)
	}
	if readFile(t, filepath.Join(h.binDir, "geth.previous")) != string(gethBytes) ||
		readFile(t, h.stateFile+".previous") != "v0.1.0\n" {
		t.Fatal("rollback lost its recovery pair")
	}

	// Verify pre-reset chaindata was restored intact.
	seed1Geth := filepath.Join(h.dataDir, "seed1", "geth")
	marker, err := os.ReadFile(filepath.Join(seed1Geth, "chaindata", "OLD_CHAIN_MARKER"))
	if err != nil {
		t.Fatalf("expected restored chaindata/OLD_CHAIN_MARKER: %v", err)
	}
	if strings.TrimSpace(string(marker)) != "old-chain-ghost-seed@1" {
		t.Fatalf("unexpected restored marker: %q", string(marker))
	}

	// Verify failed new chaindata was preserved as chaindata.failed-* (not deleted).
	failedMatches, err := filepath.Glob(filepath.Join(seed1Geth, "chaindata.failed-*"))
	if err != nil || len(failedMatches) != 1 {
		t.Fatalf("expected 1 chaindata.failed-* directory, got %v (err=%v)", failedMatches, err)
	}
	failedMarker, err := os.ReadFile(filepath.Join(failedMatches[0], "NEW_FAILED_MARKER"))
	if err != nil {
		t.Fatalf("expected NEW_FAILED_MARKER inside %s: %v", failedMatches[0], err)
	}
	if strings.TrimSpace(string(failedMarker)) != "failed-new-chain" {
		t.Fatalf("unexpected failed marker: %q", string(failedMarker))
	}

	// Verify chaindata.old-* was moved back (no longer left behind).
	oldMatches, _ := filepath.Glob(filepath.Join(seed1Geth, "chaindata.old-*"))
	if len(oldMatches) != 0 {
		t.Fatalf("expected chaindata.old-* to be restored, still found: %v", oldMatches)
	}

	requireRetainedApproval(t, h)
}

func pendingUnits(h *seedHarness) string {
	var ids []string
	for _, unit := range h.units {
		info, err := os.Stat(filepath.Join(h.unitDatadir(unit), "geth", "chaindata"))
		if err != nil {
			h.t.Fatal(err)
		}
		stat := info.Sys().(*syscall.Stat_t)
		ids = append(ids, fmt.Sprintf("%d:%d", stat.Dev, stat.Ino))
	}
	return " pending " + strings.Join(h.units, ".service,") + ".service " + strings.Join(ids, ",") + "\n"
}

func requireRetainedApproval(t *testing.T, h *seedHarness) {
	t.Helper()
	binary := []byte(h.makeFakeGethScript(h.newCommit, "NEW_GETH"))
	want := "v0.2.0 " + seedSHA256Hex(h.releaseFile["install.sh"]) + " " + seedSHA256Hex(binary) + pendingUnits(h)
	if got := readFile(t, h.stateFile); got != want {
		t.Fatalf("approval after recovery = %q, want %q", got, want)
	}
	if out, code := h.runUpdater("--check"); code != 3 {
		t.Fatalf("restored binary reported current: %d %s", code, out)
	}
}

func TestSeedUpdateRollbackOnCrashOrIPCFailure(t *testing.T) {
	h := newSeedHarness(t, []string{"ghost-seed@1", "ghost-seed@2", "ghost-miner"}, "v0.2.0", "2000")
	h.writeFile(h.stateFile, []byte("v0.1.0\n"), 0644)
	h.writeFile(filepath.Join(h.simDir, "scenario"), []byte("crash_ipc\n"), 0644)

	out, code := h.runUpdater()
	if code == 0 {
		t.Fatalf("expected non-zero exit when ghost-seed@2 crash-loops on IPC\noutput:\n%s", out)
	}
	if !strings.Contains(out, "crash-looped") || !strings.Contains(out, "rolling back to previous geth") {
		t.Fatalf("expected crash-loop rollback log, got:\n%s", out)
	}

	gethBytes, err := os.ReadFile(h.gethPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gethBytes), "OLD_GETH") {
		t.Fatalf("expected old geth restored after crash rollback")
	}

	// Both ghost-seed@1 (already restarted) and ghost-seed@2 (failed unit) must be stopped and started again.
	actionsBytes, err := os.ReadFile(filepath.Join(h.simDir, "actions.log"))
	if err != nil {
		t.Fatal(err)
	}
	actions := string(actionsBytes)
	for _, want := range []string{
		"stop ghost-seed@1.service",
		"stop ghost-seed@2.service",
		"start ghost-seed@1.service",
		"start ghost-seed@2.service",
	} {
		if !strings.Contains(actions, want) {
			t.Fatalf("expected %q in rollback actions:\n%s", want, actions)
		}
	}

	requireRetainedApproval(t, h)
	// The approval and the executable now differ, as after interruption
	// between their two atomic renames. A second failure must not lower
	// the approval to the backup version.
	if out, code := h.runUpdater(); code == 0 || !strings.Contains(out, "rolling back to previous geth") {
		t.Fatalf("retry failed to restore executable: %d %s", code, out)
	}
	requireRetainedApproval(t, h)
	if readFile(t, h.gethPath) != string(gethBytes) {
		t.Fatal("second rollback lost the verified executable")
	}
}

func TestSeedStaleUnitFailureKeepsConfirmedRelease(t *testing.T) {
	h := newSeedHarness(t, []string{"ghost-seed@1", "ghost-seed@2"}, "v0.2.0", "2000")
	h.writeFile(h.stateFile, []byte("v0.1.0\n"), 0644)
	if out, code := h.runUpdater(); code != 0 {
		t.Fatalf("first activation: %d %s", code, out)
	}
	before, approval := readFile(t, h.gethPath), readFile(t, h.stateFile)
	if strings.Contains(approval, "pending") || !strings.Contains(before, "NEW_GETH") {
		t.Fatal("release was not confirmed")
	}
	exe := filepath.Join(h.procDir, "1000", "exe")
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(h.gethPath+" (deleted)", exe); err != nil {
		t.Fatal(err)
	}
	h.writeFile(filepath.Join(h.simDir, "scenario"), []byte("fail_first\n"), 0644)
	out, code := h.runUpdater()
	if code == 0 || !strings.Contains(out, "Keeping confirmed") || readFile(t, h.gethPath) != before || readFile(t, h.stateFile) != approval {
		t.Fatalf("restart disturbed a confirmed release: %d %s", code, out)
	}
	if err := os.Remove(exe); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(h.gethPath+" (deleted)", exe); err != nil {
		t.Fatal(err)
	}
	h.writeFile(filepath.Join(h.simDir, "scenario"), []byte("unexpected_reset\n"), 0644)
	out, code = h.runUpdater()
	if code == 0 || !strings.Contains(out, "restoring pre-reset chaindata") || readFile(t, h.gethPath) != before || readFile(t, h.stateFile) != approval {
		t.Fatalf("unexpected reset disturbed a confirmed release: %d %s", code, out)
	}
	marker := filepath.Join(h.dataDir, "seed1", "geth", "chaindata", "OLD_CHAIN_MARKER")
	if strings.TrimSpace(readFile(t, marker)) != "old-chain-ghost-seed@1" || strings.TrimSpace(readFile(t, filepath.Join(h.simDir, "ghost-seed@1", "active"))) != "0" {
		t.Fatal("failed stale unit did not stop with its original data")
	}
}

func TestSeedActivationRechecksPreviouslyRestartedUnits(t *testing.T) {
	h := newSeedHarness(t, []string{"ghost-seed@1", "ghost-seed@2"}, "v0.2.0", "2000")
	h.writeFile(h.stateFile, []byte("v0.1.0\n"), 0644)
	h.writeFile(filepath.Join(h.simDir, "scenario"), []byte("late_crash\n"), 0644)
	before := readFile(t, h.gethPath)
	out, code := h.runUpdater()
	if code == 0 || !strings.Contains(out, "activation health check failed") || !strings.Contains(out, "recovery health check passed") || readFile(t, h.gethPath) != before {
		t.Fatalf("previously restarted unit failed unattended: %d %s", code, out)
	}
	requireRetainedApproval(t, h)
}

func TestSeedInterruptedActivationKeepsWorkingBackup(t *testing.T) {
	h := newSeedHarness(t, []string{"ghost-seed@1", "ghost-seed@2"}, "v0.3.0", "3000")
	backup := filepath.Join(h.binDir, "geth.previous")
	good := []byte(readFile(t, h.gethPath))
	oldReceipt := []byte("v0.1.0\n")
	h.writeFile(backup, good, 0755)
	h.writeFile(h.stateFile+".previous", oldReceipt, 0644)
	hashes := fmt.Sprintf("%s  %s\n%s  %s.previous\n", seedSHA256Hex(good), backup, seedSHA256Hex(oldReceipt), h.stateFile)
	h.writeFile(h.stateFile+".previous.sha256", []byte(seedSHA256Hex([]byte(hashes))+"\n"), 0644)
	unconfirmed := []byte(h.makeFakeGethScript(h.oldCommit, "UNCONFIRMED"))
	h.writeFile(h.gethPath, unconfirmed, 0755)
	h.writeFile(h.stateFile, []byte("v0.2.0 "+strings.Repeat("1", 64)+" "+seedSHA256Hex(unconfirmed)+pendingUnits(h)), 0644)
	// Simulate interruption between the data rename and failure handling.
	// Other dated directories are retained and must not be selected by age.
	chain := filepath.Join(h.unitDatadir("ghost-seed@2"), "geth", "chaindata")
	if err := os.Rename(chain, chain+".old-20260101"); err != nil {
		t.Fatal(err)
	}
	h.writeFile(filepath.Join(chain+".old-20260301", "unrelated"), []byte("saved"), 0644)
	h.writeFile(filepath.Join(chain, "new-data"), []byte("latest"), 0644)
	pending := readFile(t, h.stateFile)
	if out, code := h.runUpdater(); code == 0 || !strings.Contains(out, "interrupted activation moved chain data") || readFile(t, h.stateFile) != pending || readFile(t, h.gethPath) != string(good) {
		t.Fatalf("interrupted data recovery: %d %s", code, out)
	}
	if strings.TrimSpace(readFile(t, filepath.Join(chain, "OLD_CHAIN_MARKER"))) != "old-chain-ghost-seed@2" || readFile(t, filepath.Join(chain+".old-20260301", "unrelated")) != "saved" {
		t.Fatal("recovery chose the wrong chain")
	}
	h.writeFile(h.gethPath, unconfirmed, 0755)
	h.writeFile(filepath.Join(h.simDir, "scenario"), []byte("fail_first\n"), 0644)
	out, code := h.runUpdater()
	if !strings.Contains(out, "recovery health check passed") || !strings.Contains(readFile(t, filepath.Join(h.simDir, "actions.log")), "start ghost-seed@2.service") {
		t.Fatalf("failed to recover the rest of the interrupted rollout: %s", out)
	}
	pending = readFile(t, h.stateFile)
	// Recovery was interrupted just after restoring the directories.
	// Starting the old group must not depend on any network request.
	for _, phase := range []string{"activating", "recovering"} {
		h.writeFile(h.stateFile, []byte(strings.Replace(pending, " pending ", " "+phase+" ", 1)), 0644)
		h.writeFile(filepath.Join(h.simDir, "ghost-seed@2", "active"), []byte("0\n"), 0644)
		h.writeFile(filepath.Join(h.mockBin, "curl"), []byte("#!/bin/bash\ntouch \"$SIM_DIR/network-used\"\nexit 1\n"), 0755)
		if out, code := h.runUpdater(); code == 0 || !strings.Contains(out, "recovery health check passed") || readFile(t, h.stateFile) != pending || readFile(t, h.gethPath) != string(good) {
			t.Fatalf("failed to resume local %s: %d %s", phase, code, out)
		}
		if _, err := os.Stat(filepath.Join(h.simDir, "network-used")); !os.IsNotExist(err) {
			t.Fatalf("%s used network during recovery", phase)
		}
		if err := os.Remove(filepath.Join(h.mockBin, "curl")); err != nil {
			t.Fatal(err)
		}
	}
	// A peer outage on the old build must not lock out a newer release.
	h.writeFile(h.stateFile, []byte(strings.Replace(pending, " pending ", " recovering ", 1)), 0644)
	h.writeFile(filepath.Join(h.simDir, "offline"), []byte("yes"), 0644)
	if out, code := h.runUpdater(); code == 0 || !strings.Contains(out, "approved upgrade can be retried") || readFile(t, h.stateFile) != pending {
		t.Fatalf("network outage trapped recovery: %d %s", code, out)
	}
	if err := os.Remove(filepath.Join(h.simDir, "offline")); err != nil {
		t.Fatal(err)
	}
	// An inactive, disabled unit drops out of the current inventory.
	// The original group must still be required on the next attempt.
	allUnits := h.units
	h.units = h.units[:1]
	h.writeFile(filepath.Join(h.mockBin, "systemctl"), []byte(h.makeFakeSystemctlScript()), 0755)
	before := readFile(t, h.stateFile)
	if out, code := h.runUpdater(); code == 0 || !strings.Contains(out, "restore the pending unit group") || readFile(t, h.stateFile) != before || readFile(t, h.gethPath) != string(good) {
		t.Fatalf("shrinking the rollout group changed the approved state: %d %s", code, out)
	}
	h.units = allUnits
	h.writeFile(filepath.Join(h.mockBin, "systemctl"), []byte(h.makeFakeSystemctlScript()), 0755)
	if code == 0 || !strings.Contains(out, "rolling back to previous geth") || readFile(t, h.gethPath) != string(good) || readFile(t, backup) != string(good) {
		t.Fatalf("restored unconfirmed executable: %d %s", code, out)
	}
	if !strings.HasPrefix(readFile(t, h.stateFile), "v0.3.0 ") || !strings.HasSuffix(readFile(t, h.stateFile), pendingUnits(h)) {
		t.Fatal("failed activation lost the higher minimum")
	}
	h.writeFile(filepath.Join(h.simDir, "scenario"), []byte("normal\n"), 0644)
	if out, code := h.runUpdater(); code != 0 || strings.Contains(readFile(t, h.stateFile), "pending") {
		t.Fatalf("retry failed to confirm the approved build: %d %s", code, out)
	}
}

func TestSeedUpdateAllowResetClusterRollout(t *testing.T) {
	h := newSeedHarness(t, []string{"ghost-seed@1", "ghost-seed@2", "ghost-miner"}, "v0.2.0", "2000")
	h.writeFile(h.stateFile, []byte("build-50-0123456789ab\n"), 0644)
	h.writeFile(filepath.Join(h.simDir, "scenario"), []byte("allow_reset_cluster\n"), 0644)

	// --check before update reports due (exit 3).
	if checkOut, checkCode := h.runUpdater("--check"); checkCode != 3 {
		t.Fatalf("--check before update exited %d, want 3\noutput:\n%s", checkCode, checkOut)
	}

	out, code := h.runUpdater("--allow-reset")
	if code != 0 {
		t.Fatalf("expected --allow-reset cluster rollout to succeed, exited %d\noutput:\n%s", code, out)
	}
	if !strings.Contains(out, "genesis-reset health check passed on "+h.newGenesis) {
		t.Fatalf("expected genesis-reset health check pass log, got:\n%s", out)
	}

	// Verify seeds restarted before miner.
	actionsBytes, err := os.ReadFile(filepath.Join(h.simDir, "actions.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(actionsBytes)), "\n")
	wantOrder := []string{
		"restart ghost-seed@1.service",
		"restart ghost-seed@2.service",
		"restart ghost-miner.service",
	}
	if len(lines) != len(wantOrder) {
		t.Fatalf("restart actions = %v, want %v", lines, wantOrder)
	}
	for i := range wantOrder {
		if lines[i] != wantOrder[i] {
			t.Fatalf("action[%d] = %q, want %q (all=%v)", i, lines[i], wantOrder[i], lines)
		}
	}

	// Verify new geth installed, geth.previous preserved, and RELEASE written.
	gethBytes, err := os.ReadFile(h.gethPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gethBytes), "NEW_GETH") {
		t.Fatalf("expected new geth installed")
	}
	prevBytes, err := os.ReadFile(filepath.Join(h.binDir, "geth.previous"))
	if err != nil {
		t.Fatalf("expected geth.previous to be preserved after successful update: %v", err)
	}
	if !strings.Contains(string(prevBytes), "OLD_GETH") {
		t.Fatalf("expected geth.previous to contain OLD_GETH")
	}
	stateBytes, err := os.ReadFile(h.stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if want := "v0.2.0 " + seedSHA256Hex(h.releaseFile["install.sh"]) + " " + seedSHA256Hex(gethBytes); strings.TrimSpace(string(stateBytes)) != want {
		t.Fatalf("RELEASE = %q, want %q", strings.TrimSpace(string(stateBytes)), want)
	}

	// --check after update reports already up to date (exit 0).
	if checkOut, checkCode := h.runUpdater("--check"); checkCode != 0 {
		t.Fatalf("--check after update exited %d, want 0\noutput:\n%s", checkCode, checkOut)
	}
}

func TestSeedUpdateNeedsDurableRecordBeforeReplacingBinary(t *testing.T) {
	h := newSeedHarness(t, []string{"ghost-seed@1"}, "v0.2.0", "2000")
	h.writeFile(h.stateFile, []byte("v0.1.0\n"), 0644)
	// A directory in place of the staging file causes a write failure
	// even for a privileged runner.
	if err := os.Mkdir(h.stateFile+".new", 0700); err != nil {
		t.Fatal(err)
	}
	before := readFile(t, h.gethPath)
	out, code := h.runUpdater()
	if code == 0 || !strings.Contains(out, "could not write approved release") ||
		readFile(t, h.gethPath) != before || readFile(t, h.stateFile) != "v0.1.0\n" {
		t.Fatalf("receipt failure: %d %s", code, out)
	}
}

func TestSeedUpdateRequiresIndependentApproval(t *testing.T) {
	for _, file := range []string{"install.sh.sig", "install.sh.root.sig"} {
		t.Run(file, func(t *testing.T) {
			h := newSeedHarness(t, []string{"ghost-seed@1"}, "v0.2.0", "2000")
			h.writeFile(h.stateFile, []byte("v0.1.0\n"), 0644)
			h.releaseFile[file] = newSigner(t).sign(h.releaseFile["install.sh"])
			before := readFile(t, h.gethPath)
			out, code := h.runUpdater()
			if code == 0 || !strings.Contains(out, "lacks a current independent approval") {
				t.Fatalf("expected approval refusal, got %d: %s", code, out)
			}
			if readFile(t, h.gethPath) != before || readFile(t, h.stateFile) != "v0.1.0\n" {
				t.Fatal("an unapproved release changed the seed")
			}
		})
	}
}

func TestSeedSameCommitRequiresApprovedBytes(t *testing.T) {
	h := newSeedHarness(t, []string{"ghost-seed@1"}, "v0.2.0", "2000")
	approved := []byte(h.makeFakeGethScript(h.newCommit, "NEW_GETH"))
	receipt := "v0.2.0 " + seedSHA256Hex(h.releaseFile["install.sh"]) + " " + seedSHA256Hex(approved)
	h.writeFile(h.stateFile, []byte(receipt+"\n"), 0644)
	h.writeFile(h.gethPath, []byte(h.makeFakeGethScript(h.newCommit, "OLD_GETH")), 0755)
	exeLink := filepath.Join(h.procDir, "1000", "exe")
	if err := os.Remove(exeLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(h.gethPath, exeLink); err != nil {
		t.Fatal(err)
	}
	if out, code := h.runUpdater("--check"); code != 3 {
		t.Fatalf("uncommitted binary reported current: %d %s", code, out)
	}
	h.writeFile(h.gethPath, approved, 0755)
	if out, code := h.runUpdater("--check"); code != 0 {
		t.Fatalf("approved binary not current: %d %s", code, out)
	}
}

func TestSeedRefusesUnverifiedRollbackAfterInterruption(t *testing.T) {
	h := newSeedHarness(t, []string{"ghost-seed@1"}, "v0.2.0", "2000")
	approved := []byte(h.makeFakeGethScript(h.newCommit, "NEW_GETH"))
	receipt := "v0.2.0 " + seedSHA256Hex(h.releaseFile["install.sh"]) + " " + seedSHA256Hex(approved)
	h.writeFile(h.stateFile, []byte(receipt+"\n"), 0644)
	h.writeFile(filepath.Join(h.simDir, "scenario"), []byte("crash_ipc\n"), 0644)
	before := readFile(t, h.gethPath)
	out, code := h.runUpdater()
	if code == 0 || !strings.Contains(out, "no verified previous executable") ||
		readFile(t, h.gethPath) != before || readFile(t, h.stateFile) != receipt+"\n" {
		t.Fatalf("unsafe rollback source: %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(h.binDir, "geth.previous")); !os.IsNotExist(err) {
		t.Fatal("unmatched geth was saved for rollback")
	}
}

func TestSeedReplacementRequiresSameApprovedInstaller(t *testing.T) {
	h := newSeedHarness(t, []string{"ghost-seed@1"}, "v0.2.0", "2000")
	for _, record := range []string{"v0.2.0", "v0.2.0 " + strings.Repeat("0", 64) + " " + strings.Repeat("1", 64)} {
		h.writeFile(h.stateFile, []byte(record+"\n"), 0644)
		before := readFile(t, h.gethPath)
		out, code := h.runUpdater()
		if code == 0 || !strings.Contains(out, "requires the same approved installer") ||
			readFile(t, h.gethPath) != before || readFile(t, h.stateFile) != record+"\n" {
			t.Fatalf("same build replacement: %d %s", code, out)
		}
	}
}

func TestSeedUpdateRefusesDowngradeEndToEnd(t *testing.T) {
	h := newSeedHarness(t, []string{"ghost-seed@1"}, "v0.1.0", "1000")
	h.writeFile(h.stateFile, []byte("v0.2.0\n"), 0644)

	out, code := h.runUpdater()
	if code == 0 {
		t.Fatalf("expected downgrade refusal, got exit 0\noutput:\n%s", out)
	}
	if !strings.Contains(out, "older than the installed v0.2.0") {
		t.Fatalf("expected downgrade refusal message, got:\n%s", out)
	}
	gethBytes, err := os.ReadFile(h.gethPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gethBytes), "OLD_GETH") {
		t.Fatalf("expected installed geth to remain untouched on downgrade refusal")
	}
}

func TestChainFreshScenarios(t *testing.T) {
	units := []string{"ghost-seed@1", "ghost-seed@2", "ghost-seed@3", "ghost-miner"}
	unitsStr := strings.Join(units, " ")

	newReadyHarness := func(t *testing.T, tag, releaseBuild string) *seedHarness {
		t.Helper()
		h := newSeedHarness(t, units, tag, releaseBuild)
		// Install the release's geth and point every unit's proc exe symlink to it.
		h.writeFile(h.gethPath, []byte(h.makeFakeGethScript(h.newCommit, "NEW_GETH")), 0755)
		for _, u := range units {
			pidBytes, err := os.ReadFile(filepath.Join(h.simDir, u, "pid"))
			if err != nil {
				t.Fatal(err)
			}
			pid := strings.TrimSpace(string(pidBytes))
			exeLink := filepath.Join(h.procDir, pid, "exe")
			_ = os.Remove(exeLink)
			if err := os.Symlink(h.gethPath, exeLink); err != nil {
				t.Fatal(err)
			}
		}
		return h
	}

	t.Run("healthy_semver", func(t *testing.T) {
		h := newReadyHarness(t, "v0.3.1", "3001")
		out, code := h.runFresh(unitsStr)
		if code != 0 {
			t.Fatalf("expected healthy chain to pass, exited %d\noutput:\n%s", code, out)
		}
		if !strings.Contains(out, "ok   all active nodes share genesis") ||
			!strings.Contains(out, "ok   seed 1's latest block 42 is") {
			t.Fatalf("unexpected healthy output:\n%s", out)
		}
	})

	t.Run("healthy_legacy_tag", func(t *testing.T) {
		// Create harness first with placeholder tag, then re-tag with legacy build-N-sha12 matching commit.
		h := newReadyHarness(t, "v0.3.1", "3001")
		h.releaseTag = "build-77-" + h.newCommit[:12]
		out, code := h.runFresh(unitsStr)
		if code != 0 {
			t.Fatalf("expected legacy tag healthy chain to pass, exited %d\noutput:\n%s", code, out)
		}
		if !strings.Contains(out, "is the latest release "+h.releaseTag) {
			t.Fatalf("unexpected legacy output:\n%s", out)
		}
	})

	t.Run("genesis_mismatch_fails", func(t *testing.T) {
		h := newReadyHarness(t, "v0.3.1", "3001")
		h.writeFile(filepath.Join(h.simDir, "ghost-seed@2", "genesis"), []byte(h.newGenesis+"\n"), 0644)
		out, code := h.runFresh(unitsStr)
		if code == 0 {
			t.Fatalf("expected genesis mismatch to fail, exited 0\noutput:\n%s", out)
		}
		if !strings.Contains(out, "FAIL ghost-seed@2 is on genesis "+h.newGenesis) {
			t.Fatalf("expected genesis mismatch failure line, got:\n%s", out)
		}
	})

	t.Run("stale_block_fails", func(t *testing.T) {
		h := newReadyHarness(t, "v0.3.1", "3001")
		staleTS := fmt.Sprintf("%d\n", time.Now().Unix()-450)
		h.writeFile(filepath.Join(h.simDir, "ghost-seed@1", "timestamp"), []byte(staleTS), 0644)
		out, code := h.runFresh(unitsStr)
		if code == 0 {
			t.Fatalf("expected stale block to fail, exited 0\noutput:\n%s", out)
		}
		if !strings.Contains(out, "FAIL seed 1's latest block 42 is") {
			t.Fatalf("expected stale block failure line, got:\n%s", out)
		}
	})

	t.Run("block_zero_within_grace_passes", func(t *testing.T) {
		h := newReadyHarness(t, "v0.3.1", "3001")
		h.writeFile(filepath.Join(h.simDir, "ghost-seed@1", "block"), []byte("0\n"), 0644)
		h.writeFile(filepath.Join(h.simDir, "ghost-seed@1", "timestamp"), []byte("0\n"), 0644)
		pidBytes, err := os.ReadFile(filepath.Join(h.simDir, "ghost-seed@1", "pid"))
		if err != nil {
			t.Fatal(err)
		}
		recent := time.Now().Add(-15 * time.Second)
		if err := os.Chtimes(filepath.Join(h.procDir, strings.TrimSpace(string(pidBytes))), recent, recent); err != nil {
			t.Fatal(err)
		}
		out, code := h.runFresh(unitsStr)
		if code != 0 {
			t.Fatalf("expected block 0 within grace to pass, exited %d\noutput:\n%s", code, out)
		}
		if !strings.Contains(out, "ok   seed 1 is at fresh genesis block 0") {
			t.Fatalf("expected block 0 grace ok line, got:\n%s", out)
		}
	})

	t.Run("block_zero_past_grace_fails", func(t *testing.T) {
		h := newReadyHarness(t, "v0.3.1", "3001")
		h.writeFile(filepath.Join(h.simDir, "ghost-seed@1", "block"), []byte("0\n"), 0644)
		h.writeFile(filepath.Join(h.simDir, "ghost-seed@1", "timestamp"), []byte("0\n"), 0644)
		pidBytes, err := os.ReadFile(filepath.Join(h.simDir, "ghost-seed@1", "pid"))
		if err != nil {
			t.Fatal(err)
		}
		oldStart := time.Now().Add(-450 * time.Second)
		if err := os.Chtimes(filepath.Join(h.procDir, strings.TrimSpace(string(pidBytes))), oldStart, oldStart); err != nil {
			t.Fatal(err)
		}
		out, code := h.runFresh(unitsStr)
		if code == 0 {
			t.Fatalf("expected block 0 past grace to fail, exited 0\noutput:\n%s", out)
		}
		if !strings.Contains(out, "FAIL seed 1 is still at genesis block 0") {
			t.Fatalf("expected block 0 past grace failure line, got:\n%s", out)
		}
	})
}
