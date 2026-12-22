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

// Package local shares guarded console and backup handling between the
// disconnected recovery and independent approval commands.
package local

import (
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
	"golang.org/x/term"
)

// Never propagate library errors containing input (including secret identities).
var Refused = errors.New("recovery check failed")

const (
	MaxFile = 16 << 10
	MaxWork = 18
)

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(b) == 0 || int64(len(b)) > limit {
		clear(b)
		return nil, Refused
	}
	return b, nil
}

func ReadFile(path string) ([]byte, error) {
	return ReadSized(path, MaxFile)
}

// ReadSized requires a nonempty regular file no larger than limit.
func ReadSized(path string, limit int64) ([]byte, error) {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, Refused
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, Refused
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) {
		return nil, Refused
	}
	return readLimited(f, limit)
}

// Never replace an existing file. Flush before reporting success. A partial
// file from an interrupted write is invalid and cannot be used for recovery.
func Create(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return Refused
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return Refused
	}
	return nil
}

func Seal(data []byte, r age.Recipient) ([]byte, error) {
	var out bytes.Buffer
	w, err := age.Encrypt(&out, r)
	if err != nil {
		return nil, Refused
	}
	if _, err = w.Write(data); err != nil || w.Close() != nil {
		return nil, Refused
	}
	return out.Bytes(), nil
}

func OpenBackup(ciphertext []byte, i age.Identity) ([]byte, error) {
	if len(ciphertext) > MaxFile {
		return nil, Refused
	}
	r, err := age.Decrypt(bytes.NewReader(ciphertext), i)
	if err != nil {
		return nil, Refused
	}
	// Read through authenticated EOF, including the last chunk.
	return readLimited(r, 4096)
}

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func NewCode() string {
	var b [32]byte
	rand.Read(b[:])
	defer clear(b[:])
	return encoding.EncodeToString(b[:])
}

func ReadCode(tty *os.File) (string, error) {
	fmt.Fprintln(tty, "Enter the recovery code from paper (hidden):")
	raw, err := term.ReadPassword(int(tty.Fd()))
	defer clear(raw)
	fmt.Fprintln(tty)
	if err != nil {
		return "", Refused
	}
	code := strings.ReplaceAll(strings.TrimSpace(string(raw)), " ", "")
	if len(code) != encoding.EncodedLen(32) {
		return "", Refused
	}
	decoded, err := encoding.DecodeString(code)
	defer clear(decoded)
	if err != nil || encoding.EncodeToString(decoded) != code {
		return "", Refused
	}
	return code, nil
}

func Console() (*os.File, error) {
	// An operator must use a trusted local console. These checks do not
	// establish physical isolation, which the operator must verify separately.
	for _, name := range []string{"SSH_CLIENT", "SSH_TTY", "SSH_CONNECTION", "CI", "GITHUB_ACTIONS"} {
		if os.Getenv(name) != "" {
			return nil, errors.New("use a local disconnected console, outside remote sessions and CI")
		}
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, Refused
	}

	if !term.IsTerminal(int(tty.Fd())) {
		tty.Close()
		return nil, Refused
	}
	fmt.Fprintln(tty, "Use only on a disconnected computer with no terminal recording or screen sharing.")
	return tty, nil
}

func ConfirmCode(tty *os.File) (string, error) {
	code := NewCode()
	fmt.Fprintln(tty, "Write this code on paper. Keep it separate from all backup media. Never send it.")
	for i := 0; i < len(code); i += 4 {
		if _, err := fmt.Fprint(tty, code[i:i+4], " "); err != nil {
			return "", Refused
		}
	}
	fmt.Fprintln(tty)
	check, err := ReadCode(tty)
	if err != nil || check != code {
		return "", errors.New("codes did not match, no backup was created")
	}
	return code, nil
}
