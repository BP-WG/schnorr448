package schnorr448

import (
	"runtime"
	"unsafe"
)

// Signature represents a canonical 112-byte (R || s) Schnorr signature over Decaf448,
// where R (bytes[0..56]) is a canonical RFC 9496 Decaf448 element encoding and
// s (bytes[56..112]) is a canonical little-endian scalar strictly in [0, l - 1].
type Signature struct {
	raw [SignatureLen]byte
}

// ValidateSignature validates that b is 112 bytes long with canonical R and canonical s < l.
func ValidateSignature(b []byte) error {
	if err := RequireFixedBytes(b, SignatureLen); err != nil {
		return err
	}
	if err := ValidateElement(b[:ElementLen]); err != nil {
		return ErrInvalidSignature
	}
	if err := ValidateScalar(b[ElementLen:SignatureLen]); err != nil {
		return ErrInvalidSignature
	}
	return nil
}

// SignatureFromBytes validates and constructs a canonical 112-byte (R || s) Signature.
func SignatureFromBytes(b []byte) (Signature, error) {
	if err := ValidateSignature(b); err != nil {
		return Signature{}, err
	}
	var out Signature
	copy(out.raw[:], b)
	return out, nil
}

// SignatureFromComponents constructs and validates a Signature from 56-byte R and 56-byte s slices.
func SignatureFromComponents(r, s []byte) (Signature, error) {
	if err := RequireFixedBytes(r, ElementLen); err != nil {
		return Signature{}, err
	}
	if err := RequireFixedBytes(s, ScalarLen); err != nil {
		return Signature{}, err
	}
	var combined [SignatureLen]byte
	copy(combined[:ElementLen], r)
	copy(combined[ElementLen:], s)
	defer Zeroize(combined[ElementLen:])
	return SignatureFromBytes(combined[:])
}

// SignatureFromHex decodes a 224-character hexadecimal string into a validated Signature.
func SignatureFromHex(hexStr string) (Signature, error) {
	decoded, err := DecodeHex(hexStr, SignatureLen, false)
	if err != nil {
		return Signature{}, err
	}
	return SignatureFromBytes(decoded)
}

// Bytes returns a fresh 112-byte copy of the canonical (R || s) signature encoding.
func (sig Signature) Bytes() []byte {
	out := make([]byte, SignatureLen)
	copy(out, sig.raw[:])
	return out
}

// BytesArray returns the 112-byte (R || s) signature encoding by value.
func (sig Signature) BytesArray() [SignatureLen]byte {
	return sig.raw
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (sig Signature) MarshalBinary() ([]byte, error) {
	return sig.Bytes(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (sig *Signature) UnmarshalBinary(data []byte) error {
	parsed, err := SignatureFromBytes(data)
	if err != nil {
		return err
	}
	*sig = parsed
	return nil
}

// Hex encodes sig as lowercase hexadecimal.
func (sig Signature) Hex() string {
	return EncodeHexLower(sig.raw[:])
}

// UpperHex encodes sig as uppercase hexadecimal.
func (sig Signature) UpperHex() string {
	return EncodeHexUpper(sig.raw[:])
}

// RBytes returns a fresh 56-byte copy of the nonce commitment R (bytes[0..56]).
func (sig Signature) RBytes() []byte {
	out := make([]byte, ElementLen)
	copy(out, sig.raw[:ElementLen])
	return out
}

// SBytes returns a fresh 56-byte copy of the response scalar s (bytes[56..112]).
func (sig Signature) SBytes() []byte {
	out := make([]byte, ScalarLen)
	copy(out, sig.raw[ElementLen:])
	return out
}

// RElement decodes R into a validated Decaf448 Element.
func (sig Signature) RElement() (Element, error) {
	return ElementFromBytes(sig.raw[:ElementLen])
}

// SScalar decodes s into an off-heap validated Scalar.
func (sig Signature) SScalar() (*Scalar, error) {
	rawS := sig.SBytes()
	defer Zeroize(rawS)
	return ScalarFromBytes(rawS)
}

// Equal compares sig and other in constant time.
func (sig Signature) Equal(other Signature) bool {
	return CtEq(sig.raw[:], other.raw[:])
}

// Compare compares sig and other in unsigned byte-lexicographical order (-1, 0, +1).
func (sig Signature) Compare(other Signature) int {
	return CompareUnsignedLex(sig.raw[:], other.raw[:])
}

// String returns the lowercase hexadecimal encoding of sig.
func (sig Signature) String() string {
	return sig.Hex()
}

func signSeckeyPtr(skPtr unsafe.Pointer, digest []byte, auxRand []byte) (Signature, error) {
	if err := RequireFixedBytes(digest, DigestLen); err != nil {
		return Signature{}, err
	}
	var stagedDigest [DigestLen]byte
	copy(stagedDigest[:], digest)

	var stagedAux [AuxRandLen]byte
	var auxPtr unsafe.Pointer
	if auxRand != nil {
		if err := RequireFixedBytes(auxRand, AuxRandLen); err != nil {
			return Signature{}, err
		}
		copy(stagedAux[:], auxRand)
		defer Zeroize(stagedAux[:])
		auxPtr = unsafe.Pointer(&stagedAux[0])
	}

	var out Signature
	rc := FfiSign(
		unsafe.Pointer(&out.raw[0]),
		skPtr,
		unsafe.Pointer(&stagedDigest[0]),
		auxPtr,
	)
	runtime.KeepAlive(&stagedDigest)
	runtime.KeepAlive(&stagedAux)
	runtime.KeepAlive(&out)
	if rc != StatusOK {
		return Signature{}, ErrorFromProtoStatus(rc, false)
	}
	return out, nil
}

// Sign produces a 112-byte hedged deterministic Schnorr Signature over a 32-byte digest under sk.
//
// Passing auxRand == nil produces the identical deterministic signature to 32 zero bytes;
// a non-nil auxRand slice must be 32 bytes long.
func Sign(sk *SecretKey, digest []byte, auxRand []byte) (Signature, error) {
	if sk == nil {
		return Signature{}, ErrInvalidSecretKey
	}
	var out Signature
	err := sk.WithPtr(func(skPtr unsafe.Pointer) error {
		var signErr error
		out, signErr = signSeckeyPtr(skPtr, digest, auxRand)
		return signErr
	})
	if err != nil {
		return Signature{}, err
	}
	return out, nil
}

// SignDeterministic produces a purely deterministic 112-byte Schnorr Signature (auxRand == nil).
func SignDeterministic(sk *SecretKey, digest []byte) (Signature, error) {
	return Sign(sk, digest, nil)
}

// SignHedged produces a 112-byte Schnorr Signature hedged with 32 bytes of auxiliary randomness.
func SignHedged(sk *SecretKey, digest []byte, auxRand []byte) (Signature, error) {
	if err := RequireFixedBytes(auxRand, AuxRandLen); err != nil {
		return Signature{}, err
	}
	return Sign(sk, digest, auxRand)
}

// SignWithKeyPair signs digest using kp's secret key and optional 32-byte auxRand.
func SignWithKeyPair(kp *KeyPair, digest []byte, auxRand []byte) (Signature, error) {
	if kp == nil {
		return Signature{}, ErrInvalidSecretKey
	}
	sk, err := kp.SecretKey()
	if err != nil {
		return Signature{}, err
	}
	defer sk.Close()
	return Sign(sk, digest, auxRand)
}

// SignKeyPairDeterministic signs digest deterministically using kp's secret key.
func SignKeyPairDeterministic(kp *KeyPair, digest []byte) (Signature, error) {
	return SignWithKeyPair(kp, digest, nil)
}

// SignKeyPairHedged signs digest hedged with 32-byte auxRand using kp's secret key.
func SignKeyPairHedged(kp *KeyPair, digest []byte, auxRand []byte) (Signature, error) {
	if err := RequireFixedBytes(auxRand, AuxRandLen); err != nil {
		return Signature{}, err
	}
	return SignWithKeyPair(kp, digest, auxRand)
}

// Verify strictly verifies a 112-byte (R || s) Schnorr Signature over a 32-byte digest against pk.
func Verify(pk PublicKey, digest []byte, sig Signature) error {
	if err := RequireFixedBytes(digest, DigestLen); err != nil {
		return err
	}
	stagedPk := pk.BytesArray()
	var stagedDigest [DigestLen]byte
	copy(stagedDigest[:], digest)
	stagedSig := sig.raw

	rc := FfiVerify(
		unsafe.Pointer(&stagedPk[0]),
		unsafe.Pointer(&stagedDigest[0]),
		unsafe.Pointer(&stagedSig[0]),
	)
	runtime.KeepAlive(&stagedPk)
	runtime.KeepAlive(&stagedDigest)
	runtime.KeepAlive(&stagedSig)
	return ErrorFromProtoStatus(rc, true)
}

// VerifyKeyPair strictly verifies sig over digest against kp's public key.
func VerifyKeyPair(kp *KeyPair, digest []byte, sig Signature) error {
	if kp == nil {
		return ErrInvalidPublicKey
	}
	return Verify(kp.PublicKey(), digest, sig)
}

// VerifyRaw verifies raw unparsed public key (56 B) and signature (112 B) slices over digest (32 B)
// in a single C ABI call.
func VerifyRaw(pk []byte, digest []byte, sig []byte) error {
	if err := RequireFixedBytes(pk, PublicKeyLen); err != nil {
		return err
	}
	if err := RequireFixedBytes(digest, DigestLen); err != nil {
		return err
	}
	if err := RequireFixedBytes(sig, SignatureLen); err != nil {
		return err
	}
	var stagedPk [PublicKeyLen]byte
	copy(stagedPk[:], pk)
	var stagedDigest [DigestLen]byte
	copy(stagedDigest[:], digest)
	var stagedSig [SignatureLen]byte
	copy(stagedSig[:], sig)

	rc := FfiVerify(
		unsafe.Pointer(&stagedPk[0]),
		unsafe.Pointer(&stagedDigest[0]),
		unsafe.Pointer(&stagedSig[0]),
	)
	runtime.KeepAlive(&stagedPk)
	runtime.KeepAlive(&stagedDigest)
	runtime.KeepAlive(&stagedSig)
	return ErrorFromProtoStatus(rc, true)
}
