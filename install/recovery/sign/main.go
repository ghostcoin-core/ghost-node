// Command sign produces only public release signatures on a disconnected console.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"time"

	"github.com/ethereum/go-ethereum/install/internal/handoff"
	"github.com/ethereum/go-ethereum/install/recovery/internal/local"
)

func run(args []string) error {
	if len(args) != 7 {
		return fmt.Errorf("usage: offline-sign TAG COMMIT RUN ARTIFACT STAGED-DIR PRIVATE-KEY NEW-BUNDLE")
	}
	tty, err := local.Console()
	if err != nil {
		return err
	}
	defer tty.Close()
	r := handoff.Release{Tag: args[0], Commit: args[1], Run: args[2], Artifact: args[3]}
	info, err := os.Lstat(args[5])
	if err != nil || info.Mode().Perm()&0077 != 0 {
		return local.Refused
	}
	fmt.Fprintf(tty, "Compare with the independently reviewed release: %q commit %q run %q artifact %q. Type the exact commit to sign: ", r.Tag, r.Commit, r.Run, r.Artifact)
	confirm, err := bufio.NewReader(tty).ReadString('\n')
	if err != nil || confirm != r.Commit+"\n" {
		return local.Refused
	}
	data, err := local.ReadFile(args[5])
	if err != nil {
		return local.Refused
	}
	defer clear(data)
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(rest) != 0 || !bytes.HasPrefix(data, []byte("-----BEGIN PRIVATE KEY-----\n")) {
		return local.Refused
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return local.Refused
	}
	defer clear(key)
	bundle, err := r.Process(args[4], "install", "", func(msg []byte) []byte { return ed25519.Sign(key, msg) }, time.Now())
	if err != nil {
		return err
	}
	return saveBundle(args[6], bundle)
}

func saveBundle(path, bundle string) error {
	// workflow_dispatch must receive the exact canonical encoding.
	return local.Create(path, []byte(bundle))
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
