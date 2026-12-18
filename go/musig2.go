package schnorr448

import (
	"fmt"
	"math"
	"runtime"
	"sync/atomic"
	"unsafe"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

// SecNonce represents a single-use 168-byte MuSig2* secret nonce (k1, k2, pk) bound to a signer's public key.
//
// Stored off-heap in a decaf448.SecretBuffer. Exposes neither Clone nor Bytes/ToBytes,
// redacts String/GoString, and enforces single-use semantics: Session.PartialSign
// unconditionally wipes and releases the native buffer on BOTH success and error paths,
// and any subsequent attempt to sign (including after Close) fails with ErrInvalidNonce.
type SecNonce struct {
	secret   *decaf448.SecretBuffer
	boundPk  PublicKey
	consumed atomic.Bool
}

// PublicKey returns the signer PublicKey bound to sn at nonce generation time.
func (sn *SecNonce) PublicKey() PublicKey {
	if sn == nil {
		return PublicKey{}
	}
	return sn.boundPk
}

// IsClosed reports whether sn has been consumed or zeroized.
func (sn *SecNonce) IsClosed() bool {
	if sn == nil {
		return true
	}
	return sn.consumed.Load() || sn.secret.IsClosed()
}

func (sn *SecNonce) consumeForPartialSign(fn func(snPtr unsafe.Pointer) (PartialSignature, error)) (PartialSignature, error) {
	if sn == nil || !sn.consumed.CompareAndSwap(false, true) || sn.secret.IsClosed() {
		if sn != nil && sn.secret != nil {
			sn.secret.Close()
		}
		return PartialSignature{}, ErrInvalidNonce
	}
	defer sn.secret.Close()

	var out PartialSignature
	err := sn.secret.WithPtr(ErrInvalidNonce, func(snPtr unsafe.Pointer) error {
		var signErr error
		out, signErr = fn(snPtr)
		return signErr
	})
	if err != nil {
		return PartialSignature{}, err
	}
	return out, nil
}

// Zeroize marks sn as consumed and wipes its 168-byte off-heap buffer via decaf448_zeroize.
func (sn *SecNonce) Zeroize() {
	if sn == nil {
		return
	}
	sn.consumed.Store(true)
	if sn.secret != nil {
		sn.secret.Zeroize()
	}
}

// Close implements io.Closer by marking sn consumed and wiping its off-heap buffer.
func (sn *SecNonce) Close() error {
	sn.Zeroize()
	return nil
}

// String redacts secret nonce material.
func (sn *SecNonce) String() string {
	if sn.IsClosed() {
		return "SecNonce([ZEROIZED])"
	}
	return "SecNonce([REDACTED])"
}

// GoString implements fmt.GoStringer with redacted output.
func (sn *SecNonce) GoString() string {
	return sn.String()
}

// PubNonce represents an individual signer's 112-byte MuSig2* public nonce (R1 || R2).
type PubNonce struct {
	raw [PubNonceLen]byte
}

// ValidatePubNonce validates that b is 112 bytes with two canonical non-identity Decaf448 encodings.
func ValidatePubNonce(b []byte) error {
	if err := RequireFixedBytes(b, PubNonceLen); err != nil {
		return err
	}
	if err := ValidatePublicKey(b[:PublicKeyLen]); err != nil {
		return ErrInvalidNonce
	}
	if err := ValidatePublicKey(b[PublicKeyLen:]); err != nil {
		return ErrInvalidNonce
	}
	return nil
}

// PubNonceFromBytes validates and constructs a PubNonce from 112 bytes (R1 || R2).
func PubNonceFromBytes(b []byte) (PubNonce, error) {
	if err := ValidatePubNonce(b); err != nil {
		return PubNonce{}, err
	}
	var out PubNonce
	copy(out.raw[:], b)
	return out, nil
}

// PubNonceFromHex decodes a 224-character hexadecimal string into a validated PubNonce.
func PubNonceFromHex(hexStr string) (PubNonce, error) {
	decoded, err := DecodeHex(hexStr, PubNonceLen, false)
	if err != nil {
		return PubNonce{}, err
	}
	return PubNonceFromBytes(decoded)
}

// Bytes returns a fresh 112-byte slice copy of pn.
func (pn PubNonce) Bytes() []byte {
	out := make([]byte, PubNonceLen)
	copy(out, pn.raw[:])
	return out
}

// BytesArray returns the 112-byte (R1 || R2) encoding by value.
func (pn PubNonce) BytesArray() [PubNonceLen]byte {
	return pn.raw
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (pn PubNonce) MarshalBinary() ([]byte, error) {
	return pn.Bytes(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (pn *PubNonce) UnmarshalBinary(data []byte) error {
	parsed, err := PubNonceFromBytes(data)
	if err != nil {
		return err
	}
	*pn = parsed
	return nil
}

// Hex encodes pn as lowercase hexadecimal.
func (pn PubNonce) Hex() string {
	return EncodeHexLower(pn.raw[:])
}

// UpperHex encodes pn as uppercase hexadecimal.
func (pn PubNonce) UpperHex() string {
	return EncodeHexUpper(pn.raw[:])
}

// Equal compares pn and other in constant time.
func (pn PubNonce) Equal(other PubNonce) bool {
	return CtEq(pn.raw[:], other.raw[:])
}

// Compare compares pn and other in unsigned byte-lexicographical order (-1, 0, +1).
func (pn PubNonce) Compare(other PubNonce) int {
	return CompareUnsignedLex(pn.raw[:], other.raw[:])
}

// String returns the lowercase hexadecimal encoding of pn.
func (pn PubNonce) String() string {
	return pn.Hex()
}

// AggNonce represents an aggregated 112-byte MuSig2* public nonce (R1 || R2).
//
// Per BIP-0327 (cbytes_ext / cpoint_ext), either 56-byte component may be the canonical
// all-zero identity element encoding.
type AggNonce struct {
	raw [AggNonceLen]byte
}

// ValidateAggNonce validates that b is 112 bytes with two canonical Decaf448 element encodings (identity allowed).
func ValidateAggNonce(b []byte) error {
	if err := RequireFixedBytes(b, AggNonceLen); err != nil {
		return err
	}
	if err := ValidateElement(b[:ElementLen]); err != nil {
		return ErrInvalidNonce
	}
	if err := ValidateElement(b[ElementLen:]); err != nil {
		return ErrInvalidNonce
	}
	return nil
}

// AggNonceFromBytes validates and constructs an AggNonce from 112 bytes (R1 || R2).
func AggNonceFromBytes(b []byte) (AggNonce, error) {
	if err := ValidateAggNonce(b); err != nil {
		return AggNonce{}, err
	}
	var out AggNonce
	copy(out.raw[:], b)
	return out, nil
}

// AggNonceFromHex decodes a 224-character hexadecimal string into a validated AggNonce.
func AggNonceFromHex(hexStr string) (AggNonce, error) {
	decoded, err := DecodeHex(hexStr, AggNonceLen, false)
	if err != nil {
		return AggNonce{}, err
	}
	return AggNonceFromBytes(decoded)
}

// Bytes returns a fresh 112-byte slice copy of an.
func (an AggNonce) Bytes() []byte {
	out := make([]byte, AggNonceLen)
	copy(out, an.raw[:])
	return out
}

// BytesArray returns the 112-byte (R1 || R2) encoding by value.
func (an AggNonce) BytesArray() [AggNonceLen]byte {
	return an.raw
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (an AggNonce) MarshalBinary() ([]byte, error) {
	return an.Bytes(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (an *AggNonce) UnmarshalBinary(data []byte) error {
	parsed, err := AggNonceFromBytes(data)
	if err != nil {
		return err
	}
	*an = parsed
	return nil
}

// Hex encodes an as lowercase hexadecimal.
func (an AggNonce) Hex() string {
	return EncodeHexLower(an.raw[:])
}

// UpperHex encodes an as uppercase hexadecimal.
func (an AggNonce) UpperHex() string {
	return EncodeHexUpper(an.raw[:])
}

// Equal compares an and other in constant time.
func (an AggNonce) Equal(other AggNonce) bool {
	return CtEq(an.raw[:], other.raw[:])
}

// Compare compares an and other in unsigned byte-lexicographical order (-1, 0, +1).
func (an AggNonce) Compare(other AggNonce) int {
	return CompareUnsignedLex(an.raw[:], other.raw[:])
}

// String returns the lowercase hexadecimal encoding of an.
func (an AggNonce) String() string {
	return an.Hex()
}

// PartialSignature represents a canonical 56-byte MuSig2* partial signature scalar s_i in [0, l - 1].
type PartialSignature struct {
	raw [PartialSigLen]byte
}

// ValidatePartialSignature validates that b is 56 bytes and encodes a canonical scalar in [0, l - 1].
func ValidatePartialSignature(b []byte) error {
	if err := RequireFixedBytes(b, PartialSigLen); err != nil {
		return err
	}
	if err := ValidateScalar(b); err != nil {
		return ErrInvalidPartialSig
	}
	return nil
}

// PartialSignatureFromBytes validates and constructs a PartialSignature from 56 little-endian bytes.
func PartialSignatureFromBytes(b []byte) (PartialSignature, error) {
	if err := ValidatePartialSignature(b); err != nil {
		return PartialSignature{}, err
	}
	var out PartialSignature
	copy(out.raw[:], b)
	return out, nil
}

// PartialSignatureFromHex decodes a 112-character hexadecimal string into a validated PartialSignature.
func PartialSignatureFromHex(hexStr string) (PartialSignature, error) {
	decoded, err := DecodeHex(hexStr, PartialSigLen, false)
	if err != nil {
		return PartialSignature{}, err
	}
	return PartialSignatureFromBytes(decoded)
}

// Bytes returns a fresh 56-byte slice copy of ps.
func (ps PartialSignature) Bytes() []byte {
	out := make([]byte, PartialSigLen)
	copy(out, ps.raw[:])
	return out
}

// BytesArray returns the 56-byte scalar encoding by value.
func (ps PartialSignature) BytesArray() [PartialSigLen]byte {
	return ps.raw
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (ps PartialSignature) MarshalBinary() ([]byte, error) {
	return ps.Bytes(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (ps *PartialSignature) UnmarshalBinary(data []byte) error {
	parsed, err := PartialSignatureFromBytes(data)
	if err != nil {
		return err
	}
	*ps = parsed
	return nil
}

// Hex encodes ps as lowercase hexadecimal.
func (ps PartialSignature) Hex() string {
	return EncodeHexLower(ps.raw[:])
}

// UpperHex encodes ps as uppercase hexadecimal.
func (ps PartialSignature) UpperHex() string {
	return EncodeHexUpper(ps.raw[:])
}

// Equal compares ps and other in constant time.
func (ps PartialSignature) Equal(other PartialSignature) bool {
	return CtEq(ps.raw[:], other.raw[:])
}

// Compare compares ps and other in unsigned byte-lexicographical order (-1, 0, +1).
func (ps PartialSignature) Compare(other PartialSignature) int {
	return CompareUnsignedLex(ps.raw[:], other.raw[:])
}

// String returns the lowercase hexadecimal encoding of ps.
func (ps PartialSignature) String() string {
	return ps.Hex()
}

// KeyAggContext represents a cached 200-byte MuSig2* key-aggregation context.
type KeyAggContext struct {
	raw [KeyAggCtxLen]byte
}

// AggregatePublicKeys non-interactively aggregates pubkeys into a cached KeyAggContext.
func AggregatePublicKeys(pubkeys []PublicKey) (KeyAggContext, error) {
	return KeyAgg(pubkeys)
}

// KeyAggContextFromBytes validates and deserializes a KeyAggContext from its 200-byte C ABI representation.
func KeyAggContextFromBytes(b []byte) (KeyAggContext, error) {
	if err := RequireFixedBytes(b, KeyAggCtxLen); err != nil {
		return KeyAggContext{}, err
	}
	if err := ValidatePublicKey(b[0:56]); err != nil {
		return KeyAggContext{}, ErrInvalidContext
	}
	if err := ValidateTweak(b[56:112]); err != nil {
		return KeyAggContext{}, ErrInvalidContext
	}
	second := b[144:200]
	if !CtIsZero(second) {
		if err := ValidatePublicKey(second); err != nil {
			return KeyAggContext{}, ErrInvalidContext
		}
	}
	var out KeyAggContext
	copy(out.raw[:], b)
	return out, nil
}

// ApplyTweak applies a plain additive tweak (Q' = Q + t * G, tacc' = (tacc + t) mod l) to ctx.
func (ctx KeyAggContext) ApplyTweak(tweak *Tweak) (KeyAggContext, error) {
	return ApplyTweak(ctx, tweak)
}

// TryAggregatePublicKey validates and returns the current aggregate PublicKey Q.
func (ctx KeyAggContext) TryAggregatePublicKey() (PublicKey, error) {
	return PublicKeyFromBytes(ctx.raw[0:56])
}

// AggregatePublicKey returns the current aggregate PublicKey Q. Panics if ctx is zero-initialized.
func (ctx KeyAggContext) AggregatePublicKey() PublicKey {
	pk, err := ctx.TryAggregatePublicKey()
	if err != nil {
		panic(err)
	}
	return pk
}

// TweakAcc returns an independent off-heap Tweak containing the accumulated additive tweak scalar tacc mod l.
func (ctx KeyAggContext) TweakAcc() (*Tweak, error) {
	var rawTacc [TweakLen]byte
	copy(rawTacc[:], ctx.raw[56:112])
	defer Zeroize(rawTacc[:])
	return TweakFromBytes(rawTacc[:])
}

// KeyAggListHash returns a fresh 32-byte copy of the tagged SHA-256 hash L of the participant public-key list.
func (ctx KeyAggContext) KeyAggListHash() []byte {
	out := make([]byte, 32)
	copy(out, ctx.raw[112:144])
	return out
}

// SecondKeyBytes returns a fresh 56-byte copy of the second distinct key (or 56 zero bytes if all keys match).
func (ctx KeyAggContext) SecondKeyBytes() []byte {
	out := make([]byte, PublicKeyLen)
	copy(out, ctx.raw[144:200])
	return out
}

// StartSession initializes a cached MuSig2* signing Session from ctx, aggnonce, and 32-byte digest.
func (ctx KeyAggContext) StartSession(aggnonce AggNonce, digest []byte) (Session, error) {
	return SessionInit(ctx, aggnonce, digest)
}

// Bytes returns a fresh 200-byte copy of the C ABI KeyAggContext representation.
func (ctx KeyAggContext) Bytes() []byte {
	out := make([]byte, KeyAggCtxLen)
	copy(out, ctx.raw[:])
	return out
}

// Equal compares ctx and other in constant time.
func (ctx KeyAggContext) Equal(other KeyAggContext) bool {
	return CtEq(ctx.raw[:], other.raw[:])
}

// String formats ctx with its aggregate public key.
func (ctx KeyAggContext) String() string {
	pk, err := ctx.TryAggregatePublicKey()
	if err != nil {
		return "KeyAggContext(<invalid>)"
	}
	return fmt.Sprintf("KeyAggContext(aggPubkey=%s)", pk)
}

// Session represents a cached 368-byte MuSig2* signing session.
type Session struct {
	raw [SessionLen]byte
}

// SessionInit initializes a cached MuSig2* signing Session from ctx, aggnonce, and 32-byte digest.
func SessionInit(ctx KeyAggContext, aggnonce AggNonce, digest []byte) (Session, error) {
	if err := RequireFixedBytes(digest, DigestLen); err != nil {
		return Session{}, err
	}
	stagedCtx := ctx.raw
	defer Zeroize(stagedCtx[:])
	stagedAgg := aggnonce.raw
	var stagedDigest [DigestLen]byte
	copy(stagedDigest[:], digest)

	var out Session
	rc := FfiMusig2SessionInit(
		unsafe.Pointer(&out.raw[0]),
		unsafe.Pointer(&stagedCtx[0]),
		unsafe.Pointer(&stagedAgg[0]),
		unsafe.Pointer(&stagedDigest[0]),
	)
	runtime.KeepAlive(&stagedCtx)
	runtime.KeepAlive(&stagedAgg)
	runtime.KeepAlive(&stagedDigest)
	runtime.KeepAlive(&out)
	if rc != StatusOK {
		return Session{}, ErrorFromProtoStatus(rc, true)
	}
	return out, nil
}

// KeyAggContext returns the cached KeyAggContext bound to this signing session.
func (s Session) KeyAggContext() KeyAggContext {
	var ctx KeyAggContext
	copy(ctx.raw[:], s.raw[0:200])
	return ctx
}

// NonceCoeffBytes returns a fresh 56-byte copy of the aggregated nonce binding coefficient b.
func (s Session) NonceCoeffBytes() []byte {
	out := make([]byte, ScalarLen)
	copy(out, s.raw[200:256])
	return out
}

// FinalNonce returns the final effective nonce commitment R for this signing session.
func (s Session) FinalNonce() PublicKey {
	pk, err := PublicKeyFromBytes(s.raw[256:312])
	if err != nil {
		panic(err)
	}
	return pk
}

// ChallengeBytes returns a fresh 56-byte copy of the Schnorr challenge scalar e.
func (s Session) ChallengeBytes() []byte {
	out := make([]byte, ScalarLen)
	copy(out, s.raw[312:368])
	return out
}

// Bytes returns a fresh 368-byte copy of the C ABI Session representation.
func (s Session) Bytes() []byte {
	out := make([]byte, SessionLen)
	copy(out, s.raw[:])
	return out
}

// PartialSign produces a 56-byte PartialSignature for s, unconditionally consuming and wiping secnonce.
func (s Session) PartialSign(secnonce *SecNonce, sk *SecretKey) (PartialSignature, error) {
	return PartialSign(secnonce, sk, s)
}

// PartialVerify verifies an individual signer's psig against pubnonce and pk for this session.
func (s Session) PartialVerify(psig PartialSignature, pubnonce PubNonce, pk PublicKey) error {
	return PartialVerify(psig, pubnonce, pk, s)
}

// AggregatePartialSigs aggregates psigs for this session into a 112-byte Decaf448 Schnorr Signature.
func (s Session) AggregatePartialSigs(psigs []PartialSignature) (Signature, error) {
	return PartialSigAgg(psigs, s)
}

// Equal compares s and other in constant time.
func (s Session) Equal(other Session) bool {
	return CtEq(s.raw[:], other.raw[:])
}

// String formats s with its aggregate public key and final nonce.
func (s Session) String() string {
	pk, err1 := s.KeyAggContext().TryAggregatePublicKey()
	fn, err2 := PublicKeyFromBytes(s.raw[256:312])
	if err1 != nil || err2 != nil {
		return "Session(<invalid>)"
	}
	return fmt.Sprintf("Session(aggPubkey=%s, finalNonce=%s)", pk, fn)
}

// NonceGenOptions specifies optional defense-in-depth inputs bound into NonceGen's transcript.
type NonceGenOptions struct {
	SecKey    *SecretKey
	AggPubKey *PublicKey
	Digest    []byte
	ExtraIn   []byte
}

// SortPubkeys sorts pubkeys in place in ascending unsigned lexicographical byte order (BIP-0327 KeySort).
func SortPubkeys(pubkeys []PublicKey) error {
	if len(pubkeys) == 0 || uint64(len(pubkeys)) > math.MaxUint32 {
		return ErrInvalidSignerCount
	}
	SortPublicKeysInPlace(pubkeys)
	return nil
}

// KeyAgg non-interactively aggregates pubkeys into a cached KeyAggContext.
func KeyAgg(pubkeys []PublicKey) (KeyAggContext, error) {
	if len(pubkeys) == 0 || uint64(len(pubkeys)) > math.MaxUint32 {
		return KeyAggContext{}, ErrInvalidSignerCount
	}
	pksBuf := cCalloc(uintptr(len(pubkeys) * PublicKeyLen))
	defer cFree(pksBuf)
	pksSlice := unsafe.Slice((*byte)(pksBuf), len(pubkeys)*PublicKeyLen)
	for i, pk := range pubkeys {
		arr := pk.BytesArray()
		copy(pksSlice[i*PublicKeyLen:(i+1)*PublicKeyLen], arr[:])
	}

	var out KeyAggContext
	rc := FfiMusig2KeyAgg(unsafe.Pointer(&out.raw[0]), pksBuf, uintptr(len(pubkeys)))
	runtime.KeepAlive(&out)
	if rc != StatusOK {
		return KeyAggContext{}, ErrorFromProtoStatus(rc, true)
	}
	return out, nil
}

// ApplyTweak applies a plain additive tweak (Q' = Q + t * G, tacc' = (tacc + t) mod l) to ctx.
func ApplyTweak(ctx KeyAggContext, tweak *Tweak) (KeyAggContext, error) {
	if tweak == nil {
		return KeyAggContext{}, ErrInvalidTweak
	}
	stagedCtx := ctx.raw
	defer Zeroize(stagedCtx[:])

	var out KeyAggContext
	var rc int
	err := tweak.WithPtr(func(twPtr unsafe.Pointer) error {
		rc = FfiMusig2ApplyTweak(unsafe.Pointer(&out.raw[0]), unsafe.Pointer(&stagedCtx[0]), twPtr)
		runtime.KeepAlive(&stagedCtx)
		runtime.KeepAlive(&out)
		return nil
	})
	if err != nil {
		return KeyAggContext{}, err
	}
	if rc != StatusOK {
		return KeyAggContext{}, ErrorFromProtoStatus(rc, true)
	}
	return out, nil
}

// NonceGen generates a fresh single-use MuSig2* (SecNonce, PubNonce) pair bound to pk from
// caller-supplied 32-byte fresh sessionRand and optional defense-in-depth opts (may be nil).
func NonceGen(sessionRand []byte, pk PublicKey, opts *NonceGenOptions) (*SecNonce, PubNonce, error) {
	if err := RequireFixedBytes(sessionRand, SessionRandLen); err != nil {
		return nil, PubNonce{}, err
	}
	if opts != nil && opts.Digest != nil {
		if err := RequireFixedBytes(opts.Digest, DigestLen); err != nil {
			return nil, PubNonce{}, err
		}
	}
	if opts != nil && uint64(len(opts.ExtraIn)) > math.MaxUint32 {
		return nil, PubNonce{}, ErrInvalidExtraInput
	}

	var stagedRand [SessionRandLen]byte
	copy(stagedRand[:], sessionRand)
	defer Zeroize(stagedRand[:])

	stagedPk := pk.BytesArray()

	var stagedAggPk [PublicKeyLen]byte
	var aggPkPtr unsafe.Pointer
	if opts != nil && opts.AggPubKey != nil {
		stagedAggPk = opts.AggPubKey.BytesArray()
		aggPkPtr = unsafe.Pointer(&stagedAggPk[0])
	}

	var stagedDigest [DigestLen]byte
	var digestPtr unsafe.Pointer
	if opts != nil && opts.Digest != nil {
		copy(stagedDigest[:], opts.Digest)
		digestPtr = unsafe.Pointer(&stagedDigest[0])
	}

	var extraPtr unsafe.Pointer
	var extraLen uintptr
	if opts != nil && len(opts.ExtraIn) > 0 {
		extraLen = uintptr(len(opts.ExtraIn))
		extraPtr = cCalloc(extraLen)
		defer func() {
			ZeroizePtr(extraPtr, extraLen)
			cFree(extraPtr)
		}()
		copy(unsafe.Slice((*byte)(extraPtr), len(opts.ExtraIn)), opts.ExtraIn)
	}

	snSecret := decaf448.AllocSecretBuffer(SecNonceLen)
	succeeded := false
	defer func() {
		if !succeeded {
			snSecret.Close()
		}
	}()

	var outPn PubNonce
	var rc int
	callErr := snSecret.WithPtr(ErrInvalidNonce, func(snPtr unsafe.Pointer) error {
		if opts != nil && opts.SecKey != nil {
			return opts.SecKey.WithPtr(func(skPtr unsafe.Pointer) error {
				rc = FfiMusig2NonceGen(
					snPtr,
					unsafe.Pointer(&outPn.raw[0]),
					unsafe.Pointer(&stagedRand[0]),
					skPtr,
					unsafe.Pointer(&stagedPk[0]),
					aggPkPtr,
					digestPtr,
					extraPtr,
					extraLen,
				)
				return nil
			})
		}
		rc = FfiMusig2NonceGen(
			snPtr,
			unsafe.Pointer(&outPn.raw[0]),
			unsafe.Pointer(&stagedRand[0]),
			nil,
			unsafe.Pointer(&stagedPk[0]),
			aggPkPtr,
			digestPtr,
			extraPtr,
			extraLen,
		)
		return nil
	})
	runtime.KeepAlive(&stagedRand)
	runtime.KeepAlive(&stagedPk)
	runtime.KeepAlive(&stagedAggPk)
	runtime.KeepAlive(&stagedDigest)
	runtime.KeepAlive(&outPn)
	if callErr != nil {
		return nil, PubNonce{}, callErr
	}
	if rc != StatusOK {
		keyIsPublic := opts == nil || opts.SecKey == nil
		return nil, PubNonce{}, ErrorFromProtoStatus(rc, keyIsPublic)
	}

	var boundPkBytes [PublicKeyLen]byte
	if err := snSecret.WithPtr(ErrInvalidNonce, func(snPtr unsafe.Pointer) error {
		copy(boundPkBytes[:], unsafe.Slice((*byte)(snPtr), SecNonceLen)[112:168])
		return nil
	}); err != nil {
		return nil, PubNonce{}, err
	}
	boundPk, err := PublicKeyFromBytes(boundPkBytes[:])
	if err != nil {
		return nil, PubNonce{}, err
	}

	succeeded = true
	return &SecNonce{secret: snSecret, boundPk: boundPk}, outPn, nil
}

// CounterNonceGen generates a deterministic counter-mode MuSig2* (SecNonce, PubNonce) pair for
// RNG-less embedded devices. Callers MUST ensure counter is strictly monotonic per sk.
func CounterNonceGen(
	counter uint64,
	sk *SecretKey,
	pk PublicKey,
	aggPubKey *PublicKey,
	digest []byte,
	extraIn []byte,
) (*SecNonce, PubNonce, error) {
	if sk == nil {
		return nil, PubNonce{}, ErrInvalidSecretKey
	}
	if digest != nil {
		if err := RequireFixedBytes(digest, DigestLen); err != nil {
			return nil, PubNonce{}, err
		}
	}
	if uint64(len(extraIn)) > math.MaxUint32 {
		return nil, PubNonce{}, ErrInvalidExtraInput
	}

	stagedPk := pk.BytesArray()

	var stagedAggPk [PublicKeyLen]byte
	var aggPkPtr unsafe.Pointer
	if aggPubKey != nil {
		stagedAggPk = aggPubKey.BytesArray()
		aggPkPtr = unsafe.Pointer(&stagedAggPk[0])
	}

	var stagedDigest [DigestLen]byte
	var digestPtr unsafe.Pointer
	if digest != nil {
		copy(stagedDigest[:], digest)
		digestPtr = unsafe.Pointer(&stagedDigest[0])
	}

	var extraPtr unsafe.Pointer
	var extraLen uintptr
	if len(extraIn) > 0 {
		extraLen = uintptr(len(extraIn))
		extraPtr = cCalloc(extraLen)
		defer func() {
			ZeroizePtr(extraPtr, extraLen)
			cFree(extraPtr)
		}()
		copy(unsafe.Slice((*byte)(extraPtr), len(extraIn)), extraIn)
	}

	snSecret := decaf448.AllocSecretBuffer(SecNonceLen)
	succeeded := false
	defer func() {
		if !succeeded {
			snSecret.Close()
		}
	}()

	var outPn PubNonce
	var rc int
	callErr := snSecret.WithPtr(ErrInvalidNonce, func(snPtr unsafe.Pointer) error {
		return sk.WithPtr(func(skPtr unsafe.Pointer) error {
			rc = FfiMusig2CounterNonceGen(
				snPtr,
				unsafe.Pointer(&outPn.raw[0]),
				counter,
				skPtr,
				unsafe.Pointer(&stagedPk[0]),
				aggPkPtr,
				digestPtr,
				extraPtr,
				extraLen,
			)
			return nil
		})
	})
	runtime.KeepAlive(&stagedPk)
	runtime.KeepAlive(&stagedAggPk)
	runtime.KeepAlive(&stagedDigest)
	runtime.KeepAlive(&outPn)
	if callErr != nil {
		return nil, PubNonce{}, callErr
	}
	if rc != StatusOK {
		return nil, PubNonce{}, ErrorFromProtoStatus(rc, false)
	}

	var boundPkBytes [PublicKeyLen]byte
	if err := snSecret.WithPtr(ErrInvalidNonce, func(snPtr unsafe.Pointer) error {
		copy(boundPkBytes[:], unsafe.Slice((*byte)(snPtr), SecNonceLen)[112:168])
		return nil
	}); err != nil {
		return nil, PubNonce{}, err
	}
	boundPk, err := PublicKeyFromBytes(boundPkBytes[:])
	if err != nil {
		return nil, PubNonce{}, err
	}

	succeeded = true
	return &SecNonce{secret: snSecret, boundPk: boundPk}, outPn, nil
}

// NonceAgg aggregates individual signer pubnonces into a single 112-byte AggNonce.
func NonceAgg(pubnonces []PubNonce) (AggNonce, error) {
	if len(pubnonces) == 0 || uint64(len(pubnonces)) > math.MaxUint32 {
		return AggNonce{}, ErrInvalidSignerCount
	}
	pnsBuf := cCalloc(uintptr(len(pubnonces) * PubNonceLen))
	defer cFree(pnsBuf)
	pnsSlice := unsafe.Slice((*byte)(pnsBuf), len(pubnonces)*PubNonceLen)
	for i, pn := range pubnonces {
		copy(pnsSlice[i*PubNonceLen:(i+1)*PubNonceLen], pn.raw[:])
	}

	var out AggNonce
	rc := FfiMusig2NonceAgg(unsafe.Pointer(&out.raw[0]), pnsBuf, uintptr(len(pubnonces)))
	runtime.KeepAlive(&out)
	if rc != StatusOK {
		return AggNonce{}, ErrorFromProtoStatus(rc, true)
	}
	return out, nil
}

// PartialSign produces a 56-byte PartialSignature for session under sk, unconditionally consuming and wiping secnonce.
func PartialSign(secnonce *SecNonce, sk *SecretKey, session Session) (PartialSignature, error) {
	return secnonce.consumeForPartialSign(func(snPtr unsafe.Pointer) (PartialSignature, error) {
		if sk == nil {
			ZeroizePtr(snPtr, SecNonceLen)
			return PartialSignature{}, ErrInvalidSecretKey
		}
		stagedSession := session.raw
		defer Zeroize(stagedSession[:])

		var out PartialSignature
		var rc int
		err := sk.WithPtr(func(skPtr unsafe.Pointer) error {
			rc = FfiMusig2PartialSign(
				unsafe.Pointer(&out.raw[0]),
				snPtr,
				skPtr,
				unsafe.Pointer(&stagedSession[0]),
			)
			runtime.KeepAlive(&stagedSession)
			runtime.KeepAlive(&out)
			return nil
		})
		if err != nil {
			ZeroizePtr(snPtr, SecNonceLen)
			return PartialSignature{}, err
		}
		if rc != StatusOK {
			return PartialSignature{}, ErrorFromProtoStatus(rc, false)
		}
		return out, nil
	})
}

// PartialVerify verifies an individual signer's psig against pubnonce, pk, and session (identifiable aborts).
func PartialVerify(psig PartialSignature, pubnonce PubNonce, pk PublicKey, session Session) error {
	stagedPsig := psig.raw
	stagedPn := pubnonce.raw
	stagedPk := pk.BytesArray()
	stagedSession := session.raw
	defer Zeroize(stagedSession[:])

	rc := FfiMusig2PartialVerify(
		unsafe.Pointer(&stagedPsig[0]),
		unsafe.Pointer(&stagedPn[0]),
		unsafe.Pointer(&stagedPk[0]),
		unsafe.Pointer(&stagedSession[0]),
	)
	runtime.KeepAlive(&stagedPsig)
	runtime.KeepAlive(&stagedPn)
	runtime.KeepAlive(&stagedPk)
	runtime.KeepAlive(&stagedSession)
	return ErrorFromProtoStatus(rc, true)
}

// PartialSigAgg aggregates psigs for session into a standard 112-byte Decaf448 Schnorr Signature.
func PartialSigAgg(psigs []PartialSignature, session Session) (Signature, error) {
	if len(psigs) == 0 || uint64(len(psigs)) > math.MaxUint32 {
		return Signature{}, ErrInvalidSignerCount
	}
	psigsBuf := cCalloc(uintptr(len(psigs) * PartialSigLen))
	defer cFree(psigsBuf)
	psigsSlice := unsafe.Slice((*byte)(psigsBuf), len(psigs)*PartialSigLen)
	for i, ps := range psigs {
		copy(psigsSlice[i*PartialSigLen:(i+1)*PartialSigLen], ps.raw[:])
	}

	stagedSession := session.raw
	defer Zeroize(stagedSession[:])

	var out Signature
	rc := FfiMusig2PartialSigAgg(
		unsafe.Pointer(&out.raw[0]),
		psigsBuf,
		uintptr(len(psigs)),
		unsafe.Pointer(&stagedSession[0]),
	)
	runtime.KeepAlive(&stagedSession)
	runtime.KeepAlive(&out)
	if rc != StatusOK {
		return Signature{}, ErrorFromProtoStatus(rc, true)
	}
	return out, nil
}

// DeterministicSign performs stateless last-signer MuSig2* signing (BIP-0327 DeterministicSign)
// requiring no persistent SecNonce state or RNG.
func DeterministicSign(
	sk *SecretKey,
	aggOtherNonce AggNonce,
	pubkeys []PublicKey,
	tweaks []*Tweak,
	digest []byte,
	auxRand []byte,
) (PubNonce, PartialSignature, error) {
	if sk == nil {
		return PubNonce{}, PartialSignature{}, ErrInvalidSecretKey
	}
	if len(pubkeys) == 0 || uint64(len(pubkeys)) > math.MaxUint32 {
		return PubNonce{}, PartialSignature{}, ErrInvalidSignerCount
	}
	if uint64(len(tweaks)) > math.MaxUint32 {
		return PubNonce{}, PartialSignature{}, ErrInvalidTweak
	}
	if err := RequireFixedBytes(digest, DigestLen); err != nil {
		return PubNonce{}, PartialSignature{}, err
	}

	var stagedAux [AuxRandLen]byte
	var auxPtr unsafe.Pointer
	if auxRand != nil {
		if err := RequireFixedBytes(auxRand, AuxRandLen); err != nil {
			return PubNonce{}, PartialSignature{}, err
		}
		copy(stagedAux[:], auxRand)
		defer Zeroize(stagedAux[:])
		auxPtr = unsafe.Pointer(&stagedAux[0])
	}

	stagedAggOther := aggOtherNonce.raw
	var stagedDigest [DigestLen]byte
	copy(stagedDigest[:], digest)

	pksBuf := cCalloc(uintptr(len(pubkeys) * PublicKeyLen))
	defer cFree(pksBuf)
	pksSlice := unsafe.Slice((*byte)(pksBuf), len(pubkeys)*PublicKeyLen)
	for i, pk := range pubkeys {
		arr := pk.BytesArray()
		copy(pksSlice[i*PublicKeyLen:(i+1)*PublicKeyLen], arr[:])
	}

	var tweaksPtr unsafe.Pointer
	var tweakCount uintptr
	if len(tweaks) > 0 {
		tweakCount = uintptr(len(tweaks))
		twBytesLen := uintptr(len(tweaks) * TweakLen)
		tweaksPtr = cCalloc(twBytesLen)
		defer func() {
			ZeroizePtr(tweaksPtr, twBytesLen)
			cFree(tweaksPtr)
		}()
		twSlice := unsafe.Slice((*byte)(tweaksPtr), len(tweaks)*TweakLen)
		for i, tw := range tweaks {
			if tw == nil {
				return PubNonce{}, PartialSignature{}, ErrInvalidTweak
			}
			err := tw.WithPtr(func(twPtr unsafe.Pointer) error {
				copy(twSlice[i*TweakLen:(i+1)*TweakLen], unsafe.Slice((*byte)(twPtr), TweakLen))
				return nil
			})
			if err != nil {
				return PubNonce{}, PartialSignature{}, err
			}
		}
	}

	var outPn PubNonce
	var outPsig PartialSignature
	var rc int
	err := sk.WithPtr(func(skPtr unsafe.Pointer) error {
		rc = FfiMusig2DeterministicSign(
			unsafe.Pointer(&outPn.raw[0]),
			unsafe.Pointer(&outPsig.raw[0]),
			skPtr,
			unsafe.Pointer(&stagedAggOther[0]),
			pksBuf,
			uintptr(len(pubkeys)),
			tweaksPtr,
			tweakCount,
			unsafe.Pointer(&stagedDigest[0]),
			auxPtr,
		)
		return nil
	})
	runtime.KeepAlive(&stagedAggOther)
	runtime.KeepAlive(&stagedDigest)
	runtime.KeepAlive(&stagedAux)
	runtime.KeepAlive(&outPn)
	runtime.KeepAlive(&outPsig)
	if err != nil {
		return PubNonce{}, PartialSignature{}, err
	}
	if rc != StatusOK {
		return PubNonce{}, PartialSignature{}, ErrorFromProtoStatus(rc, false)
	}
	return outPn, outPsig, nil
}
