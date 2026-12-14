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

//go:build ghostrelease && !cgo && (linux || darwin)

package ghostpriv

// A ghostrelease binary on Linux or macOS must link the cgo proof verifier so
// it can never silently compile with rejectAll{}. Build with CGO_ENABLED=1
// (via `go run build/ci.go install`).
var _ = ghostreleaseRequiresCgoProofVerifier
