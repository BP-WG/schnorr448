# `schnorr448` — Go Bindings

Idiomatic **Go 1.24+** module (`github.com/BP-WG/schnorr448/go`, `package schnorr448`) for **hedged deterministic SHA-256 Schnorr signatures**, **HMAC-SHA256 BIP-32-like hierarchical key derivation**, and **MuSig2\*** ($n$-of-$n$ two-round Schnorr multi-signatures modeled on BIP-0327) over the RFC 9496 **Decaf448** prime-order elliptic curve group—built on top of `github.com/cyphernet-labs/decaf448.zig/go` and the freestanding, constant-time Zig implementation in `libschnorr448`.

## Highlights

- **Direct `decaf448` Unification**: Re-exports `Scalar`, `Element`, `SecretKey`, `PublicKey`, `Tweak`, `KeyPair` (`Keypair`), `OrderPublicKeys`, `SortPublicKeys`, `Zeroize`, `CtEq`, `CtIsZero`, and `Error` / `ErrorCode` directly from `github.com/cyphernet-labs/decaf448.zig/go` via Go type aliases so `errors.Is` and `errors.As` work uniformly across core and protocol operations.
- **Hedged Deterministic Schnorr Signatures (`112 B` `R || s`)**: `Signature`, `Sign`, `SignDeterministic`, `SignHedged`, `SignWithKeyPair`, `Verify`, and `VerifyRaw` over 32-byte digests with strict canonical non-malleability enforcement.
- **Homomorphic BIP-32 Key Derivation (`88 B`)**: `ChainCode`, `ChildIndex` (`ParseChildIndex`, `ParseDerivationPath`), `ExtendedSecretKey` (`Xprv`), and `ExtendedPublicKey` (`Xpub`) with non-hardened public/private homomorphism and `DeriveChildWithTweak` for watch-only MuSig2\* aggregate key derivation.
- **MuSig2\* Multi-Signatures (BIP-0327)**: `SortPubkeys`, `KeyAgg` (`KeyAggContext`), `ApplyTweak`, `NonceGen`, `CounterNonceGen`, `NonceAgg` (`AggNonce`), `SessionInit` (`Session`), single-use `PartialSign` (`SecNonce`), `PartialVerify`, `AggregatePartialSigs`, and stateless `DeterministicSign`.
- **Off-Heap Secret Memory Hygiene**: `ExtendedSecretKey` and single-use `SecNonce` store secrets off-heap in `decaf448.SecretBuffer`, wiped via `decaf448_zeroize` on deterministic `.Close()` / `.Zeroize()` (`io.Closer`) or Go 1.24+ `runtime.AddCleanup`, and redact secrets in `String()` / `GoString()`.
- **Zero-Zig Static Single-Binary Distribution**: `./go/scripts/package.sh` cross-compiles zero-`libc` static `libschnorr448.a` archives across all **6 64-bit Go platforms** (`darwin_arm64`, `darwin_amd64`, `linux_amd64`, `linux_arm64`, `windows_amd64`, `windows_arm64`) linking cleanly alongside `libdecaf448.a` with zero duplicate symbols.

## Quick Start

```go
package main

import (
	"bytes"

	schnorr448 "github.com/BP-WG/schnorr448/go"
)

func main() {
	master, err := schnorr448.MasterFromSeed(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		panic(err)
	}
	defer master.Close()

	child, err := master.DerivePathStr("m/44'/7")
	if err != nil {
		panic(err)
	}
	defer child.Close()

	xpub, err := child.ToExtendedPublic()
	if err != nil {
		panic(err)
	}

	digest := bytes.Repeat([]byte{0x11}, schnorr448.DigestLen)
	auxRand := bytes.Repeat([]byte{0xa5}, schnorr448.AuxRandLen)
	sig, err := child.SignHedged(digest, auxRand)
	if err != nil {
		panic(err)
	}
	if err := xpub.Verify(digest, sig); err != nil {
		panic(err)
	}
}
```

## Running Tests & Packaging

```sh
# Run go vet + full conformance (33 profile vectors), RFC 9496, Schnorr/BIP-32, MuSig2*, and C ABI tests:
./go/scripts/test.sh

# Stage & verify a zero-Zig 6-platform statically linked Go module:
./go/scripts/package.sh --version 0.2.0
```

## License

Apache-2.0
