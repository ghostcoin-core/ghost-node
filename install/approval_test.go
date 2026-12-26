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
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/install/internal/handoff"
)

// Exercise both the installed updater's handoff and the new installer's
// archive authorization with a local TLS fixture. Replace only the call to
// main with the two authorization steps in each signed fixture.
// No service is started.
func TestOfflineUpdateHandoff(t *testing.T) {
	root, old, next := newSigner(t), newSigner(t), newSigner(t)
	verifier := builtVerifier(t)
	archive := []byte("approved archive")
	server := serveRelease(t, "linux", archive, next.sign(archive), verifier)
	env := newInstallEnv(t, envOptions{systemctl: stubSystemctl})
	const prelude = `
set -eu
mode=update
base="$HOME/.ghost-node"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
platform
get_verifier
`
	const child = `
approve_running
asset="ghost-node-$os-$arch.tar.gz"
fetch "$release_url/$asset" "$work/$asset"
fetch "$release_url/$asset.sig" "$work/$asset.sig"
verify "$work/$asset"
check_archive "$work/$asset" "$asset"
printf 'approved archive with new key\n'
`
	script := func(key, authority *signer, build string, age time.Duration, steps string) string {
		path := writeScript(t, key, sha256Hex(verifier))
		pinRelease(t, path, server.downloadURL(firstTag))
		setBuild(t, path, build)
		pinArchive(t, path, "linux", archive)
		approveScript(t, path, authority, time.Now().Add(-age))
		editScript(t, path, func(s string) string {
			const trailer = "main \"$@\" </dev/null\n"
			if !strings.HasSuffix(s, trailer) {
				t.Fatal("installer trailer changed")
			}
			return strings.TrimSuffix(s, trailer) + prelude + steps
		})
		return path
	}
	parent := script(old, root, "10", 40*24*time.Hour, "run_newest\n")
	// A legacy timer, even when invoking a genuine newly signed child,
	// cannot enroll the offline root on the operator's behalf.
	base := filepath.Join(env.home, ".ghost-node")
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	store := func(file, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(base, file), []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	store("release-build", "10")
	migration := script(next, root, "11", time.Minute, child)
	serveInstaller(t, server, next, migration)
	signApproval(t, server, root)
	for _, current := range []string{parent, migration} {
		out, err := env.run(t, current, server, true, "GHOST_RELEASE_URL=")
		if err == nil || !strings.Contains(out, "no independently enrolled") {
			t.Fatalf("unexpected automatic enrollment: %v %s", err, out)
		}
	}
	if _, err := os.Stat(filepath.Join(base, "update-approval")); !os.IsNotExist(err) {
		t.Fatal("an automatic update enrolled an authority")
	}
	rootPin := root.pin(t)
	t.Run("manual enrollment and interrupted mirror", func(t *testing.T) {
		t.Cleanup(func() {
			store("release-build", "10")
			if err := os.Remove(filepath.Join(base, "update-approval")); err != nil {
				t.Fatal(err)
			}
		})
		manual := func(build string) string {
			file := script(next, root, build, time.Minute, "mode=install\n"+child+"record_build\n")
			serveInstaller(t, server, next, file)
			signApproval(t, server, root)
			return file
		}
		out, err := env.run(t, manual("10"), server, true, "GHOST_RELEASE_URL=")
		if err == nil || !strings.Contains(out, "differs from the recorded release") {
			t.Fatalf("legacy enrollment reused a build: %v %s", err, out)
		}
		file := manual("11")
		expected := "11 " + sha256Hex([]byte(readFile(t, file))) + " " + rootPin + "\n"
		for attempt := 0; attempt < 2; attempt++ {
			if attempt == 1 {
				// Simulate interruption after committing the approval,
				// before writing the compatibility mirror.
				if err := os.Remove(filepath.Join(base, "release-build")); err != nil {
					t.Fatal(err)
				}
			}
			out, err := env.run(t, file, server, true, "GHOST_RELEASE_URL=")
			if err != nil || readFile(t, filepath.Join(base, "update-approval")) != expected ||
				readFile(t, filepath.Join(base, "release-build")) != "11\n" {
				t.Fatalf("manual approval: %v %s", err, out)
			}
		}
	})
	serveInstaller(t, server, next, migration)
	signApproval(t, server, root)
	parentHash := sha256Hex([]byte(readFile(t, parent)))
	record := func(build, digest, pin string) {
		t.Helper()
		store("update-approval", build+" "+digest+" "+pin)
	}
	record("10", parentHash, rootPin)
	t.Run("stale updater cannot compare recorded build", func(t *testing.T) {
		// The approved build advanced while the compatibility mirror
		// and the running updater still name the previous release.
		record("11", sha256Hex([]byte("another signed build 11")), rootPin)
		t.Cleanup(func() { record("10", parentHash, rootPin) })
		for _, current := range []string{parent, migration} {
			out, err := env.run(t, current, server, true, "GHOST_RELEASE_URL=")
			if err == nil || !strings.Contains(out, "running installer differs") {
				t.Fatalf("stale installation: %v %s", err, out)
			}
		}
	})
	t.Run("finish matching retry after interrupted activation", func(t *testing.T) {
		record("11", sha256Hex([]byte(readFile(t, migration))), rootPin)
		t.Cleanup(func() { record("10", parentHash, rootPin) })
		out, err := env.run(t, parent, server, true, "GHOST_RELEASE_URL=")
		if err != nil || !strings.Contains(out, "approved archive with new key") {
			t.Fatalf("retry after interruption: %v %s", err, out)
		}
	})
	t.Run("concurrent activation stops before install", func(t *testing.T) {
		lock, err := os.OpenFile(filepath.Join(env.home, ".ghost-node-activation.lock"), os.O_CREATE|os.O_RDWR, 0600)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		out, err := env.run(t, migration, server, true, "GHOST_RELEASE_URL=")
		if err == nil || !strings.Contains(out, "installation lock") || strings.Contains(out, "approved archive") {
			t.Fatalf("concurrent activation: %v %s", err, out)
		}
	})
	// A long-offline installation can still check a newer approval.
	for _, tc := range []struct {
		name              string
		authority, signer *signer
		build             string
		age               time.Duration
		want              string
	}{
		{"approved rotation", root, next, "11", time.Minute, ""},
		{"online key alone", old, old, "11", time.Minute, "offline approval"},
		{"replaced key", root, old, "11", time.Minute, "does not match the release key"},
		{"expired approval", root, next, "11", 31 * 24 * time.Hour, "expired"},
		{"old approved build", root, next, "9", time.Minute, "older than"},
		{"same build changed", root, next, "10", time.Minute, "differs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := script(next, root, tc.build, tc.age, child)
			serveInstaller(t, server, tc.signer, path)
			signApproval(t, server, tc.authority)
			out, err := env.run(t, parent, server, true, "GHOST_RELEASE_URL=")
			installed := strings.Contains(out, "approved archive with new key")
			if tc.want == "" {
				if err != nil || !installed {
					t.Fatalf("handoff: %v %s", err, out)
				}
			} else if err == nil || installed || !strings.Contains(out, tc.want) {
				t.Fatalf("unexpected handoff: %v %s", err, out)
			}
		})
	}
	// The preinstalled root remains authoritative even on a manual
	// reinstall. A fresh script must match both the anchor and its body.
	path := script(next, root, "12", time.Minute, child)
	serveInstaller(t, server, next, path)
	signApproval(t, server, root)
	for _, tc := range []struct{ file, value, want string }{
		{"update-approval", "10 " + parentHash + " different", "installed update authority changed"},
		{"release-build", "invalid", "recorded release build is invalid"},
	} {
		store(tc.file, tc.value)
		out, err := env.run(t, path, server, true)
		if err == nil || !strings.Contains(out, tc.want) || strings.Contains(out, "approved archive with new key") {
			t.Fatalf("%s should stop installation: %s", tc.file, out)
		}
		record("10", parentHash, rootPin)
	}
}

// Check that the lock survives the first checker and lasts until
// the shell closes the descriptor behind its standard input.
func TestOfflineLockLifetime(t *testing.T) {
	root := t.TempDir()
	checker := filepath.Join(root, "ghost-verify")
	if err := os.WriteFile(checker, builtVerifier(t), 0700); err != nil {
		t.Fatal(err)
	}
	const script = `
set -eu
exec 9>>lockfile
./ghost-verify --lock <&9
if ./ghost-verify --lock >>log 2>&1 0>>lockfile; then exit 1; fi
exec 9>&-
./ghost-verify --lock 0>>lockfile
`
	cmd := exec.Command("sh", "-c", script)
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("lock lifetime: %v %s", err, out)
	}
}

// A service can live beyond main. Use a disposable command instead of
// starting a node and check that only the installer holds the kernel lock.
func TestOfflineLockStaysWithInstaller(t *testing.T) {
	root, key := newSigner(t), newSigner(t)
	verifier := builtVerifier(t)
	server := serveRelease(t, "linux", nil, nil, verifier)
	env := newInstallEnv(t, envOptions{systemctl: stubSystemctl})
	path := writeScript(t, key, sha256Hex(verifier))
	pinRelease(t, path, server.downloadURL(firstTag))
	setBuild(t, path, "1")
	approveScript(t, path, root, time.Now().Add(-time.Minute))
	editScript(t, path, func(s string) string {
		const trailer = "main \"$@\" </dev/null\n"
		if !strings.HasSuffix(s, trailer) {
			t.Fatal("installer trailer changed")
		}
		return strings.TrimSuffix(s, trailer) + `
activate_release() {
    if "$verifier" --lock 0>>"$HOME/.ghost-node-activation.lock"; then
        echo 'lock released too soon' >&2
        exit 1
    fi
    sh -c '
        for fd in /proc/self/fd/*; do
            if [ "$fd" -ef "$HOME/.ghost-node-activation.lock" ]; then
                echo "activation lock inherited" >&2
                exit 1
            fi
        done
    '
    echo 'isolated activation'
}
` + trailer
	})
	serveInstaller(t, server, key, path)
	signApproval(t, server, root)
	for range 2 {
		out, err := env.run(t, path, server, true, "GHOST_RELEASE_URL=")
		if err != nil || !strings.Contains(out, "isolated activation") {
			t.Fatalf("lock isolation: %v %s", err, out)
		}
	}
}

// Use the actual tag pinning and publication checks. No release credentials
// are needed, and the fixture never executes a candidate file.
func TestOfflinePublication(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl unavailable")
	}
	authority, signer := newSigner(t), newSigner(t)
	root := t.TempDir()
	install := filepath.Join(root, "install")
	if err := os.Mkdir(install, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	path := writeScript(t, signer, "")
	approveScript(t, path, authority, time.Now().Add(-time.Minute))
	source := readFile(t, path)
	write(filepath.Join(install, "install.sh"), []byte(source))
	write(filepath.Join(install, "release-key.pub"), []byte(signer.pem(t)))
	gate, err := filepath.Abs("check-approval.sh")
	if err != nil {
		t.Fatal(err)
	}
	dist, _ := distDir(t, map[string]func(string) string{"install.sh": func(string) string { return source }})
	installer := filepath.Join(dist, "install.sh")
	if out, err := runPinEnv(t, installer, dist, actionsEnv); err != nil {
		t.Fatalf("prepare: %s (%v)", out, err)
	}
	const revision = "0123456789abcdef0123456789abcdef01234567"
	candidate := strings.Replace(readFile(t, installer), "release_commit=UNCONFIGURED", "release_commit="+revision, 1)
	for _, arch := range []string{"amd64", "arm64"} {
		setup := []byte("setup-" + arch)
		write(filepath.Join(dist, "ghost-setup-windows-"+arch+".exe"), setup)
		candidate = strings.Replace(candidate, "windows_setup_"+arch+"=UNCONFIGURED", fmt.Sprintf("windows_setup_%s=%x", arch, sha256.Sum256(setup)), 1)
	}
	for _, ext := range []string{"ps1", "cmd"} {
		body := []byte("launcher-" + ext)
		write(filepath.Join(dist, "install."+ext), body)
		candidate = strings.Replace(candidate, "windows_"+ext+"=UNCONFIGURED", fmt.Sprintf("windows_%s=%x", ext, sha256.Sum256(body)), 1)
	}
	write(installer, []byte(candidate))
	checker := filepath.Join(root, "checkcandidate")
	if out, err := exec.Command("go", "build", "-o", checker, "./checkcandidate").CombinedOutput(); err != nil {
		t.Fatalf("build candidate checker: %v %s", err, out)
	}
	script := []byte(readFile(t, installer))
	run := func(ok bool) {
		t.Helper()
		cmd := exec.Command("bash", gate, dist, checker)
		cmd.Dir = root
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "SHA=" + revision}, actionsEnv...)
		for _, setting := range actionsEnv {
			if tag, ok := strings.CutPrefix(setting, "GITHUB_REF_NAME="); ok {
				cmd.Env = append(cmd.Env, "TAG="+tag)
			}
		}
		out, err := cmd.CombinedOutput()
		if ok != (err == nil) {
			t.Fatalf("publish allowed=%v: %v %s", ok, err, out)
		}
	}
	run(false)
	write(installer+".root.sig", signer.sign(script))
	run(false)
	write(installer+".root.sig", authority.sign(script))
	run(false)
	signed := authority.approve(t, script)
	signed[len(signed)-1] ^= 1
	write(installer+".root.sig", signed)
	run(false)
	signed[len(signed)-1] ^= 1
	write(installer+".root.sig", signed)
	run(true)
	t.Run("disconnected release", func(t *testing.T) {
		r := handoff.Release{Tag: testTag, Commit: revision, Run: "12", Artifact: "14"}
		now := time.Now()
		bundle, err := r.Process(dist, install, "", signer.sign, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.Process(dist, install, "", authority.sign, now); err == nil {
			t.Fatal("accepted authority as release signer")
		}
		if _, err := r.Process(dist, install, bundle, nil, now.Add(31*24*time.Hour)); err == nil {
			t.Fatal("accepted expired approval")
		}
		stage := filepath.Join(root, "dist")
		if err := os.Mkdir(stage, 0700); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(dist)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if entry.Name() == "install.sh.root.sig" {
				continue
			}
			write(filepath.Join(stage, entry.Name()), []byte(readFile(t, filepath.Join(dist, entry.Name()))))
		}
		// Use the same verifier and GitHub provenance checks as the protected job.
		for _, name := range []string{"check-publication.sh", "review-policy.sh"} {
			write(filepath.Join(install, name), []byte(readFile(t, name)))
		}
		bin := t.TempDir()
		if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(readFile(t, "testdata/review.sh")), 0700); err != nil {
			t.Fatal(err)
		}
		check := func(want bool, program string, args ...string) {
			t.Helper()
			cmd := exec.Command(program, args...)
			cmd.Dir = root
			cmd.Env = []string{"PATH=" + bin + ":" + os.Getenv("PATH"), "GITHUB_REPOSITORY=ghostcoin-core/ghost-node", "GITHUB_RUN_ID=15", "GITHUB_ACTOR_ID=13", "GITHUB_REF_PROTECTED=true", "GITHUB_REF=refs/heads/main", "GITHUB_RUN_ATTEMPT=1", "DIGEST=fixture", "RUNNER_TEMP=" + root, "TAG=" + r.Tag, "SHA=" + r.Commit, "CANDIDATE=" + r.Run, "ARTIFACT=" + r.Artifact, "RELEASE_BUNDLE=" + bundle}
			if out, err := cmd.CombinedOutput(); (err == nil) != want {
				t.Fatalf("handoff: %v %s", err, out)
			}
		}
		check(true, checker, "stage", "dist")
		check(false, checker, "stage", "dist")
		check(true, "bash", "install/check-publication.sh")
		if err := r.VerifyStaged(stage, install, bundle, now); err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"Run", "Artifact", "Tag", "Commit", "Bundle"} {
			other := r
			data := bundle
			switch field {
			case "Run":
				other.Run = "13"
			case "Artifact":
				other.Artifact = "16"
			case "Tag":
				other.Tag = "v1.20.4"
			case "Commit":
				other.Commit = strings.Repeat("f", 40)
			case "Bundle":
				data = bundle[:len(bundle)-4]
			}
			if err := other.VerifyStaged(stage, install, data, now); err == nil {
				t.Fatalf("accepted changed %s", field)
			}
		}
		write(filepath.Join(stage, "install.sh.sig"), []byte("changed"))
		check(false, "bash", "install/check-publication.sh")
		if err := r.VerifyStaged(stage, install, bundle, now); err == nil {
			t.Fatal("accepted changed installer signature")
		}
		for _, entry := range entries {
			path := filepath.Join(dist, entry.Name())
			original := []byte(readFile(t, path))
			write(path, []byte("changed"))
			_, err := r.Process(dist, install, "", signer.sign, now)
			write(path, original)
			if err == nil {
				t.Fatalf("signed changed %s", entry.Name())
			}
		}
	})
	t.Run("automated review", func(t *testing.T) {
		cmd := exec.Command("bash", "testdata/test-review.sh", root, dist)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "SHA=" + revision, "TAG=" + testTag}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("automated review: %v %s", err, out)
		}
	})
	for _, extra := range []string{"other", ".hidden", "SHA256SUMS", "install.sh.sig"} {
		path := filepath.Join(dist, extra)
		write(path, []byte("extraneous"))
		run(false)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	// Keep the same name, count and content, but change the file type.
	launcher := filepath.Join(dist, "install.cmd")
	saved := filepath.Join(root, "standalone")
	if err := os.Rename(launcher, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(saved, launcher); err != nil {
		t.Fatal(err)
	}
	run(false)
	if err := os.Remove(launcher); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(launcher, 0700); err != nil {
		t.Fatal(err)
	}
	run(false)
	if err := os.Remove(launcher); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(saved, launcher); err != nil {
		t.Fatal(err)
	}
	run(true)
	for _, ext := range []string{"ps1", "cmd"} {
		path := filepath.Join(dist, "install."+ext)
		write(path, []byte("other launcher"))
		run(false)
		write(path, []byte("launcher-"+ext))
	}
	setup := filepath.Join(dist, "ghost-setup-windows-arm64.exe")
	write(setup, []byte("unapproved setup"))
	run(false)
	write(setup, []byte("setup-arm64"))
	run(true)
	write(installer, append(script, '\n'))
	run(false)
	write(installer, script)
	write(filepath.Join(dist, "ghost-node-linux-amd64.tar.gz"), []byte("another release"))
	run(false)
}

// Only synthetic receipts are used. No request is sent to the hosting service.
func TestPublicationReceipts(t *testing.T) {
	const fake = `#!/usr/bin/env bash
set -eu
case "$*" in
  *git/ref/tags/*) test -f "$ORDER.history"; touch "$ORDER.tag"; echo "$TAG_SHA";;
  *branches/main*)
    test -f "$ORDER.tag"
    [[ $* == *".protected == true"* ]]
    if [[ $PROTECTED = true ]]; then echo "$HEAD_SHA"; fi;;
  *runs/15/approvals) echo "$REVIEWS";;
  *runs/12) echo "$RUN";;
  *artifacts/14) echo "$BLOB";;
  *releases*) touch "$ORDER.history"; printf '%s\n' "$PREVIOUS" | jq -Rs '[split("\n")|map(select(length>0)|{tag_name:.})]';;
  *) exit 1;;
esac
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gh"), []byte(fake), 0700); err != nil {
		t.Fatal(err)
	}
	// Retain coverage of the optional team policy in isolation.
	for _, name := range []string{"check-publication.sh", "review-policy.sh"} {
		data := strings.Replace(readFile(t, name), "review_app=offline", "review_app=team", 1)
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	const revision = "0123456789abcdef0123456789abcdef01234567"
	run := fmt.Sprintf(`{"id":12,"actor":{"id":10,"type":"User"},"triggering_actor":{"id":11,"type":"User"},"event":"push","path":".github/workflows/release.yml","head_branch":"v1.1.0","head_sha":"%s","conclusion":"success","repository":{"full_name":"example/node"},"run_attempt":1}`, revision)
	blob := fmt.Sprintf(`{"id":14,"expired":false,"name":"release-candidate-1","workflow_run":{"id":12,"head_sha":"%s"}}`, revision)
	const reviews = `[{"state":"approved","user":{"type":"User","id":16},"environments":[{"name":"release"}]}]`
	for _, tc := range []struct{ name, field, value string }{
		{"approved", "", ""},
		{"tag workflow", "GITHUB_REF", "refs/tags/v1.1.0"},
		{"other head", "HEAD_SHA", "other"},
		{"tag moved", "TAG_SHA", "other"},
		{"unprotected", "GITHUB_REF_PROTECTED", "false"},
		{"protection removed after dispatch", "PROTECTED", "false"},
		{"retry", "GITHUB_RUN_ATTEMPT", "2"},
		{"wrong version", "TAG", "v1.2.0"},
		{"invalid run", "CANDIDATE", "12/other"},
		{"wrong builder", "RUN", strings.Replace(run, "release.yml", "other.yml", 1)},
		{"failed builder", "RUN", strings.Replace(run, "success", "failure", 1)},
		{"different build", "BLOB", strings.Replace(blob, "12,", "13,", 1)},
		{"wrong artifact", "ARTIFACT", "99"},
		{"obsolete artifact", "BLOB", strings.Replace(blob, "candidate-1", "candidate-2", 1)},
		{"other source", "BLOB", strings.Replace(blob, revision, "other", 1)},
		{"expired", "BLOB", strings.Replace(blob, "false", "true", 1)},
		{"self", "GITHUB_ACTOR_ID", "16"},
		{"tagger", "REVIEWS", strings.Replace(reviews, "16", "10", 1)},
		{"builder", "REVIEWS", strings.Replace(reviews, "16", "11", 1)},
		{"other environment", "REVIEWS", strings.Replace(reviews, "release", "staging", 1)},
		{"no approval", "REVIEWS", "[]"},
		{"rejected", "REVIEWS", strings.Replace(reviews, "approved", "rejected", 1)},
		{"automated", "REVIEWS", strings.Replace(reviews, "User", "Bot", 1)},
		{"already published", "PREVIOUS", "v1.1.0"},
		{"older", "PREVIOUS", "v1.0.0\nv1.1.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", filepath.Join(dir, "check-publication.sh"))
			cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "GITHUB_REPOSITORY=example/node", "GITHUB_RUN_ID=15", "GITHUB_ACTOR_ID=13",
				"ORDER=" + t.TempDir() + "/check", "PROTECTED=true", "GITHUB_REF=refs/heads/main", "GITHUB_REF_PROTECTED=true", "GITHUB_RUN_ATTEMPT=1",
				"TAG=v1.1.0", "CANDIDATE=12", "ARTIFACT=14", "SHA=" + revision, "TAG_SHA=" + revision, "HEAD_SHA=" + revision,
				"RUN=" + run, "BLOB=" + blob, "REVIEWS=" + reviews, "PREVIOUS=v1.0.9"}
			if tc.field != "" {
				cmd.Env = append(cmd.Env, tc.field+"="+tc.value)
			}
			if out, err := cmd.CombinedOutput(); (err == nil) != (tc.field == "") {
				t.Fatalf("publication decision: %v %s", err, out)
			}
		})
	}
}
