// Package handoff binds an offline-approved installer and all release signatures
// to one immutable GitHub Actions artifact. No secret travels in the bundle.
package handoff

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/install/internal/approval"
)

var files = []string{
	"ghost-node-linux-amd64.tar.gz", "ghost-node-linux-arm64.tar.gz",
	"ghost-node-darwin-amd64.tar.gz", "ghost-node-darwin-arm64.tar.gz",
	"ghost-setup-windows-amd64.exe", "ghost-setup-windows-arm64.exe",
	"ghost-verify-linux-amd64", "ghost-verify-linux-arm64", "ghost-verify-darwin-amd64", "ghost-verify-darwin-arm64",
	"install.sh", "install.ps1", "install.cmd",
}

type Release struct{ Tag, Commit, Run, Artifact string }

func (r Release) context() ([]byte, error) {
	part := "(0|[1-9][0-9]{0,2})"
	v := regexp.MustCompile("^v" + part + "[.]" + part + "[.]" + part + "$").FindStringSubmatch(r.Tag)
	id := regexp.MustCompile("^[1-9][0-9]{0,19}$")
	if v == nil || r.Tag == "v0.0.0" || !regexp.MustCompile("^[0-9a-f]{40}$").MatchString(r.Commit) || !id.MatchString(r.Run) || !id.MatchString(r.Artifact) {
		return nil, fmt.Errorf("invalid release identity")
	}
	return []byte(fmt.Sprintf("ghostcoin-core/ghost-node/offline-release/v1\n%s\n%s\n%s\n%s\n", r.Tag, r.Commit, r.Run, r.Artifact)), nil
}

func read(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > limit {
		return nil, fmt.Errorf("invalid input %s", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(st, current) {
		return nil, fmt.Errorf("changed file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != st.Size() {
		return nil, fmt.Errorf("incomplete file")
	}
	return data, nil
}

// Process signs in disconnected mode, or verifies a public bundle in publisher
// mode. The callback is supplied only by the disconnected executable.
func (r Release) Process(dir, source, bundle string, sign func([]byte) []byte, now time.Time) (string, error) {
	ctx, err := r.context()
	if err != nil {
		return "", err
	}
	template, err := read(filepath.Join(source, "install.sh"), 1<<20)
	if err != nil {
		return "", err
	}
	root, err := approval.Field(template, "update_root")
	if err != nil {
		return "", err
	}
	trusted, err := read(filepath.Join(source, "release-key.pub"), 4096)
	if err != nil {
		return "", err
	}
	script, err := read(filepath.Join(dir, "install.sh"), 1<<20)
	if err != nil {
		return "", err
	}
	size := approval.SignatureSize + (len(files)+1)*ed25519.SignatureSize
	var raw []byte
	if sign != nil {
		if bundle != "" {
			return "", fmt.Errorf("unexpected bundle")
		}
		raw, err = read(filepath.Join(dir, "install.sh.root.sig"), approval.SignatureSize)
		if err != nil {
			return "", err
		}
	} else {
		if len(bundle) != base64.StdEncoding.EncodedLen(size) {
			return "", fmt.Errorf("wrong bundle size")
		}
		raw, err = base64.StdEncoding.Strict().DecodeString(bundle)
		if err != nil || len(raw) != size || base64.StdEncoding.EncodeToString(raw) != bundle {
			return "", fmt.Errorf("invalid bundle")
		}
	}
	if len(raw) < approval.SignatureSize {
		return "", fmt.Errorf("missing offline approval")
	}
	key, err := approval.Offline(root, script, raw[:approval.SignatureSize], now)
	if err != nil || !bytes.Equal(key, trusted) {
		return "", fmt.Errorf("offline approval or release key mismatch")
	}
	pub, err := approval.ParseKey(key)
	if err != nil {
		return "", err
	}
	build := 0
	for _, s := range strings.Split(r.Tag[1:], ".") {
		n, _ := strconv.Atoi(s)
		build = build*1000 + n
	}
	fields := map[string]string{"release_commit": r.Commit, "release_build": strconv.Itoa(build), "windows_archive_amd64": "DISABLED", "windows_archive_arm64": "DISABLED"}
	for name, want := range fields {
		if got, e := approval.Field(script, name); e != nil || got != want {
			return "", fmt.Errorf("wrong %s", name)
		}
	}
	// Each signature is verified before any output is made available.
	pos := approval.SignatureSize
	check := func(data []byte) bool {
		if sign != nil {
			sig := sign(data)
			if len(sig) != ed25519.SignatureSize {
				return false
			}
			raw = append(raw, sig...)
		}
		pos += ed25519.SignatureSize
		return ed25519.Verify(pub, data, raw[pos-ed25519.SignatureSize:pos])
	}
	for _, name := range files {
		data := script
		if name != "install.sh" {
			data, err = read(filepath.Join(dir, name), 600<<20)
			if err != nil {
				return "", err
			}
			digest := fmt.Sprintf("%x", sha256.Sum256(data))
			var label string
			switch {
			case strings.HasPrefix(name, "install."):
				label = "windows_" + strings.TrimPrefix(name, "install.") + "="
			case strings.HasPrefix(name, "ghost-setup-windows-"):
				label = "windows_setup_" + strings.TrimSuffix(strings.TrimPrefix(name, "ghost-setup-windows-"), ".exe") + "="
			default:
				label = strings.TrimPrefix(name, "ghost-verify-") + " "
			}
			matches := 0
			for _, line := range strings.Split(string(script), "\n") {
				if strings.HasPrefix(line, label) {
					matches++
					if line != label+digest {
						return "", fmt.Errorf("unapproved %s", name)
					}
				}
			}
			if matches != 1 {
				return "", fmt.Errorf("missing or ambiguous pin for %s", name)
			}
		}
		if !check(data) {
			return "", fmt.Errorf("signature mismatch for %s", name)
		}
	}
	if !check(append(ctx, raw[:pos]...)) {
		return "", fmt.Errorf("release binding mismatch")
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// Stage writes only public signatures into a fresh, unsigned candidate.
func (r Release) Stage(dir, source, bundle string, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(files) {
		return fmt.Errorf("expected exactly 13 unsigned candidate files")
	}
	if _, err := r.Process(dir, source, bundle, nil, now); err != nil {
		return err
	}
	raw, _ := base64.StdEncoding.DecodeString(bundle)
	write := func(name string, data []byte) error {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		cerr := f.Close()
		if err != nil {
			return err
		}
		return cerr
	}
	if err := write("install.sh.root.sig", raw[:approval.SignatureSize]); err != nil {
		return err
	}
	raw = raw[approval.SignatureSize:]
	for _, name := range files {
		if err := write(name+".sig", raw[:ed25519.SignatureSize]); err != nil {
			return err
		}
		raw = raw[ed25519.SignatureSize:]
	}
	return nil
}

// VerifyStaged repeats authorization against the bytes about to be published.
func (r Release) VerifyStaged(dir, source, bundle string, now time.Time) error {
	if _, err := r.Process(dir, source, bundle, nil, now); err != nil {
		return err
	}
	raw, _ := base64.StdEncoding.DecodeString(bundle)
	verify := func(name string, n int) error {
		data, err := read(filepath.Join(dir, name), int64(n))
		if err != nil || !bytes.Equal(data, raw[:n]) {
			return fmt.Errorf("changed %s", name)
		}
		raw = raw[n:]
		return nil
	}
	if err := verify("install.sh.root.sig", approval.SignatureSize); err != nil {
		return err
	}
	for _, name := range files {
		if err := verify(name+".sig", ed25519.SignatureSize); err != nil {
			return err
		}
	}
	return nil
}
