//go:build linux

package install

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Do not create releases in this test. Only the receipt and upload
// protocol runs, on temporary files, with a local command double.
func TestPublishedInventory(t *testing.T) {
	const rev = "0123456789abcdef0123456789abcdef01234567"
	files := []string{
		"ghost-node-linux-amd64.tar.gz", "ghost-node-linux-arm64.tar.gz",
		"ghost-node-darwin-amd64.tar.gz", "ghost-node-darwin-arm64.tar.gz",
		"ghost-setup-windows-amd64.exe", "ghost-setup-windows-arm64.exe",
		"ghost-verify-linux-amd64", "ghost-verify-linux-arm64",
		"ghost-verify-darwin-amd64", "ghost-verify-darwin-arm64",
		"install.sh", "install.ps1", "install.cmd",
	}
	before := "checksum missing wrongTag wrongTitle wrongBody withdrawn unavailable higher same duplicate gone early main extra id short state digest omitted"
	after := "changed mutable replace other moved absent unlisted renamed otherDigest otherCommit otherRepo"
	for _, mode := range strings.Fields("valid late " + before + " " + after) {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			for _, sub := range []string{"install", "dist"} {
				if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
					t.Fatal(err)
				}
			}
			write := func(file string, data []byte) {
				if err := os.WriteFile(filepath.Join(dir, file), data, 0700); err != nil {
					t.Fatal(err)
				}
			}
			for file, target := range map[string]string{
				"testdata/publish.sh": "gh", "publish-checked.sh": "install/publish-checked.sh",
				"check-publication.sh": "install/check-publication.sh",
				"review-policy.sh":     "install/review-policy.sh",
			} {
				data, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				if file == "review-policy.sh" {
					data = []byte(strings.Replace(string(data), "review_app=offline", "review_app=team", 1))
				}
				write(target, data)
			}
			write("sleep", []byte("#!/bin/sh\nexit 0\n"))
			var rows []map[string]any
			add := func(name string, data []byte) {
				write("dist/"+name, data)
				rows = append(rows, map[string]any{"name": name, "state": "uploaded",
					"size": len(data), "id": len(rows) + 1, "digest": fmt.Sprintf("sha256:%x", sha256.Sum256(data))})
			}
			var checksums strings.Builder
			for _, file := range files {
				value := []byte("fixture: " + file)
				fmt.Fprintf(&checksums, "%x  %s\n", sha256.Sum256(value), file)
				add(file, value)
				add(file+".sig", []byte("signature for "+file))
			}
			add("install.sh.root.sig", []byte("offline"))
			add("SHA256SUMS", []byte(checksums.String()))
			if mode == "checksum" {
				write("dist/SHA256SUMS", []byte("wrong\n"))
			}
			data, err := json.Marshal(rows)
			if err != nil {
				t.Fatal(err)
			}
			write("assets.json", data)
			cmd := exec.Command("bash", "install/publish-checked.sh")
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "GH_REPO=example/node", "MODE=" + mode,
				"GITHUB_REPOSITORY=example/node", "GITHUB_RUN_ID=15", "GITHUB_ACTOR_ID=13",
				"GITHUB_REF=refs/heads/main", "GITHUB_REF_PROTECTED=true", "GITHUB_RUN_ATTEMPT=1",
				"TAG=v1.1.0", "CANDIDATE=12", "ARTIFACT=14", "SHA=" + rev}
			out, err := cmd.CombinedOutput()
			ok := mode == "valid" || mode == "late"
			expectPublic := ok || strings.Contains(" "+after+" ", " "+mode+" ")
			_, statErr := os.Stat(filepath.Join(dir, "public"))
			if (err == nil) != ok || strings.Contains(string(out), "Verified immutable release 22 and all 28") != ok ||
				(statErr == nil) != expectPublic || (statErr != nil && !os.IsNotExist(statErr)) {
				t.Fatalf("unexpected decision: %v, published: %v, %s", err, statErr == nil, out)
			}
			if want := map[string]int{"valid": 1, "late": 2, "absent": 6}[mode]; want > 0 {
				a, err := os.ReadFile(filepath.Join(dir, "attempts"))
				if err != nil || strings.Count(string(a), "x\n") != want {
					t.Fatalf("unexpected verification attempts %q, %v", a, err)
				}
			}
		})
	}
}
