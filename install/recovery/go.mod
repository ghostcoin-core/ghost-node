module github.com/ethereum/go-ethereum/install/recovery

go 1.26.0

toolchain go1.26.9

require (
	filippo.io/age v1.4.0
	github.com/cloudflare/circl v1.6.5
	github.com/ethereum/go-ethereum v0.0.0
	golang.org/x/term v0.45.0
)

require (
	filippo.io/hpke v0.4.0 // indirect
	golang.org/x/crypto v0.55.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)

replace github.com/ethereum/go-ethereum => ../..
