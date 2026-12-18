package schnorr448

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

var errClosedExtendedSecretKey = NewError(CodeInvalidSecretKey, "ExtendedSecretKey has been zeroized")

// ChainCode represents a 32-byte HMAC-SHA256 chain code bound to an extended key.
type ChainCode struct {
	raw [ChainCodeLen]byte
}

// ChainCodeFromBytes constructs a ChainCode from 32 bytes.
func ChainCodeFromBytes(b []byte) (ChainCode, error) {
	if err := RequireFixedBytes(b, ChainCodeLen); err != nil {
		return ChainCode{}, err
	}
	var out ChainCode
	copy(out.raw[:], b)
	return out, nil
}

// ChainCodeFromHex decodes a 64-character hexadecimal string into a ChainCode.
func ChainCodeFromHex(hexStr string) (ChainCode, error) {
	decoded, err := DecodeHex(hexStr, ChainCodeLen, false)
	if err != nil {
		return ChainCode{}, err
	}
	return ChainCodeFromBytes(decoded)
}

// Bytes returns a fresh 32-byte slice copy of cc.
func (cc ChainCode) Bytes() []byte {
	out := make([]byte, ChainCodeLen)
	copy(out, cc.raw[:])
	return out
}

// BytesArray returns the 32-byte chain code by value.
func (cc ChainCode) BytesArray() [ChainCodeLen]byte {
	return cc.raw
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (cc ChainCode) MarshalBinary() ([]byte, error) {
	return cc.Bytes(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (cc *ChainCode) UnmarshalBinary(data []byte) error {
	parsed, err := ChainCodeFromBytes(data)
	if err != nil {
		return err
	}
	*cc = parsed
	return nil
}

// Hex encodes cc as lowercase hexadecimal.
func (cc ChainCode) Hex() string {
	return EncodeHexLower(cc.raw[:])
}

// UpperHex encodes cc as uppercase hexadecimal.
func (cc ChainCode) UpperHex() string {
	return EncodeHexUpper(cc.raw[:])
}

// Equal compares cc and other in constant time.
func (cc ChainCode) Equal(other ChainCode) bool {
	return CtEq(cc.raw[:], other.raw[:])
}

// Compare compares cc and other in unsigned byte-lexicographical order (-1, 0, +1).
func (cc ChainCode) Compare(other ChainCode) int {
	return CompareUnsignedLex(cc.raw[:], other.raw[:])
}

// String returns the lowercase hexadecimal encoding of cc.
func (cc ChainCode) String() string {
	return cc.Hex()
}

// ChildIndex represents a BIP-32 child derivation index (normal 0..2^31-1 or hardened 2^31..2^32-1).
type ChildIndex struct {
	raw uint32
}

// NormalChildIndex constructs a non-hardened child index in [0, 0x7fffffff].
func NormalChildIndex(index uint32) (ChildIndex, error) {
	if index >= HardenedBit {
		return ChildIndex{}, ErrInvalidChildIndex
	}
	return ChildIndex{raw: index}, nil
}

// HardenedChildIndex constructs a hardened child index (HardenedBit | index) for index in [0, 0x7fffffff].
func HardenedChildIndex(index uint32) (ChildIndex, error) {
	if index >= HardenedBit {
		return ChildIndex{}, ErrInvalidChildIndex
	}
	return ChildIndex{raw: HardenedBit | index}, nil
}

// ChildIndexFromRaw wraps a raw 32-bit BIP-32 index (>= HardenedBit is hardened, < HardenedBit is normal).
func ChildIndexFromRaw(raw uint32) ChildIndex {
	return ChildIndex{raw: raw}
}

// ParseChildIndex parses a single BIP-32 path component such as "7", "44'", "44h", or "44H".
func ParseChildIndex(s string) (ChildIndex, error) {
	if len(s) == 0 {
		return ChildIndex{}, ErrInvalidChildIndex
	}
	digits := s
	hardened := false
	last := s[len(s)-1]
	if last == '\'' || last == 'h' || last == 'H' {
		digits = s[:len(s)-1]
		hardened = true
	}
	if len(digits) == 0 {
		return ChildIndex{}, ErrInvalidChildIndex
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return ChildIndex{}, ErrInvalidChildIndex
		}
	}
	val, err := strconv.ParseUint(digits, 10, 32)
	if err != nil {
		return ChildIndex{}, ErrInvalidChildIndex
	}
	if hardened {
		return HardenedChildIndex(uint32(val))
	}
	return NormalChildIndex(uint32(val))
}

// ToRaw returns the raw 32-bit BIP-32 index (including HardenedBit if hardened).
func (ci ChildIndex) ToRaw() uint32 {
	return ci.raw
}

// Raw is an alias for ToRaw.
func (ci ChildIndex) Raw() uint32 {
	return ci.raw
}

// Index returns the 31-bit index value with HardenedBit cleared ([0, 0x7fffffff]).
func (ci ChildIndex) Index() uint32 {
	return ci.raw &^ HardenedBit
}

// IsHardened reports whether ci is hardened (>= 0x80000000).
func (ci ChildIndex) IsHardened() bool {
	return (ci.raw & HardenedBit) != 0
}

// IsNormal reports whether ci is non-hardened (< 0x80000000).
func (ci ChildIndex) IsNormal() bool {
	return !ci.IsHardened()
}

// Equal reports whether ci and other represent the same child index.
func (ci ChildIndex) Equal(other ChildIndex) bool {
	return ci.raw == other.raw
}

// Compare orders ci and other by their raw 32-bit values (-1, 0, +1).
func (ci ChildIndex) Compare(other ChildIndex) int {
	switch {
	case ci.raw < other.raw:
		return -1
	case ci.raw > other.raw:
		return 1
	default:
		return 0
	}
}

// String formats ci as "<index>'" if hardened or "<index>" if normal.
func (ci ChildIndex) String() string {
	if ci.IsHardened() {
		return fmt.Sprintf("%d'", ci.Index())
	}
	return fmt.Sprintf("%d", ci.Index())
}

// ParseDerivationPath parses a BIP-32 path string such as "m", "m/44'/0'/0/7", or "0/7".
func ParseDerivationPath(path string) ([]ChildIndex, error) {
	if path == "" {
		return nil, ErrInvalidChildIndex
	}
	if path == "m" || path == "M" {
		return nil, nil
	}
	rest := path
	if strings.HasPrefix(path, "m/") || strings.HasPrefix(path, "M/") {
		rest = path[2:]
		if rest == "" {
			return nil, ErrInvalidChildIndex
		}
	}
	parts := strings.Split(rest, "/")
	out := make([]ChildIndex, len(parts))
	for i, part := range parts {
		ci, err := ParseChildIndex(part)
		if err != nil {
			return nil, err
		}
		out[i] = ci
	}
	return out, nil
}

// ExtendedSecretKey represents an 88-byte BIP-32 extended secret key (56-byte SecretKey + 32-byte ChainCode).
//
// Stored off-heap in a decaf448.SecretBuffer wiped via decaf448_zeroize on Close/Zeroize
// or GC cleanup, compared in constant time, and redacted in String/GoString.
type ExtendedSecretKey struct {
	secret *decaf448.SecretBuffer
}

// Xprv is a convenience alias for ExtendedSecretKey.
type Xprv = ExtendedSecretKey

// ExtendedPublicKey represents an 88-byte BIP-32 extended public key (56-byte PublicKey + 32-byte ChainCode).
type ExtendedPublicKey struct {
	raw [ExtendedKeyLen]byte
}

// Xpub is a convenience alias for ExtendedPublicKey.
type Xpub = ExtendedPublicKey

// MasterFromSeed derives a master ExtendedSecretKey from seed (len(seed) >= 16).
func MasterFromSeed(seed []byte) (*ExtendedSecretKey, error) {
	seedAlloc := len(seed)
	if seedAlloc == 0 {
		seedAlloc = 1
	}
	seedPtr := cCalloc(uintptr(seedAlloc))
	defer func() {
		ZeroizePtr(seedPtr, uintptr(seedAlloc))
		cFree(seedPtr)
	}()
	if len(seed) > 0 {
		copy(unsafe.Slice((*byte)(seedPtr), len(seed)), seed)
	}

	out := decaf448.AllocSecretBuffer(ExtendedKeyLen)
	var rc int
	err := out.WithPtr(errClosedExtendedSecretKey, func(outPtr unsafe.Pointer) error {
		rc = FfiBip32MasterFromSeed(outPtr, seedPtr, uintptr(len(seed)))
		return nil
	})
	if err != nil {
		out.Close()
		return nil, err
	}
	if rc != StatusOK {
		out.Close()
		return nil, ErrorFromProtoStatus(rc, false)
	}
	return &ExtendedSecretKey{secret: out}, nil
}

// ExtendedSecretKeyFromParts combines a validated SecretKey and ChainCode into an ExtendedSecretKey.
func ExtendedSecretKeyFromParts(seckey *SecretKey, chainCode ChainCode) (*ExtendedSecretKey, error) {
	if seckey == nil {
		return nil, ErrInvalidSecretKey
	}
	out := decaf448.AllocSecretBuffer(ExtendedKeyLen)
	err := seckey.WithPtr(func(skPtr unsafe.Pointer) error {
		return out.WithPtr(errClosedExtendedSecretKey, func(outPtr unsafe.Pointer) error {
			dst := unsafe.Slice((*byte)(outPtr), ExtendedKeyLen)
			copy(dst[:SecretKeyLen], unsafe.Slice((*byte)(skPtr), SecretKeyLen))
			copy(dst[SecretKeyLen:], chainCode.raw[:])
			return nil
		})
	})
	if err != nil {
		out.Close()
		return nil, err
	}
	return &ExtendedSecretKey{secret: out}, nil
}

// ExtendedSecretKeyFromBytes validates and constructs an ExtendedSecretKey from 88 bytes (seckey[56] || chain_code[32]).
func ExtendedSecretKeyFromBytes(b []byte) (*ExtendedSecretKey, error) {
	if err := RequireFixedBytes(b, ExtendedKeyLen); err != nil {
		return nil, err
	}
	if err := ValidateSecretKey(b[:SecretKeyLen]); err != nil {
		return nil, err
	}
	return &ExtendedSecretKey{secret: decaf448.CopySecretBuffer(b)}, nil
}

// ExtendedSecretKeyFromHex decodes a 176-character hexadecimal string into a validated ExtendedSecretKey.
func ExtendedSecretKeyFromHex(hexStr string) (*ExtendedSecretKey, error) {
	decoded, err := DecodeHex(hexStr, ExtendedKeyLen, true)
	if err != nil {
		return nil, err
	}
	defer Zeroize(decoded)
	return ExtendedSecretKeyFromBytes(decoded)
}

// IsClosed reports whether xprv has been zeroized.
func (xprv *ExtendedSecretKey) IsClosed() bool {
	if xprv == nil {
		return true
	}
	return xprv.secret.IsClosed()
}

// WithPtr invokes fn with the off-heap schnorr448_xprv_t pointer, or returns ErrInvalidSecretKey if closed.
func (xprv *ExtendedSecretKey) WithPtr(fn func(ptr unsafe.Pointer) error) error {
	if xprv == nil {
		return errClosedExtendedSecretKey
	}
	return xprv.secret.WithPtr(errClosedExtendedSecretKey, fn)
}

// ToBytes returns a fresh 88-byte slice copy (seckey[56] || chain_code[32]), or ErrInvalidSecretKey if closed.
func (xprv *ExtendedSecretKey) ToBytes() ([]byte, error) {
	if xprv == nil {
		return nil, errClosedExtendedSecretKey
	}
	return xprv.secret.ToBytes(errClosedExtendedSecretKey)
}

// Bytes returns a fresh 88-byte slice copy. Panics if xprv has been zeroized.
func (xprv *ExtendedSecretKey) Bytes() []byte {
	b, err := xprv.ToBytes()
	if err != nil {
		panic(err)
	}
	return b
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (xprv *ExtendedSecretKey) MarshalBinary() ([]byte, error) {
	return xprv.ToBytes()
}

// ToHex encodes xprv as lowercase hexadecimal, returning ErrInvalidSecretKey if closed.
func (xprv *ExtendedSecretKey) ToHex() (string, error) {
	raw, err := xprv.ToBytes()
	if err != nil {
		return "", err
	}
	defer Zeroize(raw)
	return EncodeHexLower(raw), nil
}

// Hex encodes xprv as lowercase hexadecimal. Panics if xprv has been zeroized.
func (xprv *ExtendedSecretKey) Hex() string {
	h, err := xprv.ToHex()
	if err != nil {
		panic(err)
	}
	return h
}

// UpperHex encodes xprv as uppercase hexadecimal. Panics if xprv has been zeroized.
func (xprv *ExtendedSecretKey) UpperHex() string {
	raw := xprv.Bytes()
	defer Zeroize(raw)
	return EncodeHexUpper(raw)
}

// SecretKeyBytes returns a fresh 56-byte copy of the embedded secret key scalar.
func (xprv *ExtendedSecretKey) SecretKeyBytes() ([]byte, error) {
	var out []byte
	err := xprv.WithPtr(func(ptr unsafe.Pointer) error {
		out = make([]byte, SecretKeyLen)
		copy(out, unsafe.Slice((*byte)(ptr), SecretKeyLen))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SecretKey returns an independent off-heap SecretKey copy for xprv.
func (xprv *ExtendedSecretKey) SecretKey() (*SecretKey, error) {
	raw, err := xprv.SecretKeyBytes()
	if err != nil {
		return nil, err
	}
	defer Zeroize(raw)
	return SecretKeyFromBytes(raw)
}

// ChainCode returns the 32-byte ChainCode bound to xprv.
func (xprv *ExtendedSecretKey) ChainCode() (ChainCode, error) {
	var out ChainCode
	err := xprv.WithPtr(func(ptr unsafe.Pointer) error {
		src := unsafe.Slice((*byte)(ptr), ExtendedKeyLen)
		copy(out.raw[:], src[SecretKeyLen:])
		return nil
	})
	if err != nil {
		return ChainCode{}, err
	}
	return out, nil
}

// ToExtendedPublic derives the ExtendedPublicKey (xpub) corresponding to xprv.
func (xprv *ExtendedSecretKey) ToExtendedPublic() (ExtendedPublicKey, error) {
	return ExtendedPublicKeyFromExtendedSecret(xprv)
}

// DerivePublicKey derives the standalone PublicKey corresponding to xprv.
func (xprv *ExtendedSecretKey) DerivePublicKey() (PublicKey, error) {
	xpub, err := xprv.ToExtendedPublic()
	if err != nil {
		return PublicKey{}, err
	}
	return xpub.TryPublicKey()
}

// PublicKey derives the standalone PublicKey corresponding to xprv. Panics if xprv has been zeroized.
func (xprv *ExtendedSecretKey) PublicKey() PublicKey {
	pk, err := xprv.DerivePublicKey()
	if err != nil {
		panic(err)
	}
	return pk
}

// DeriveChild derives a hardened or non-hardened child ExtendedSecretKey at index.
func (xprv *ExtendedSecretKey) DeriveChild(index ChildIndex) (*ExtendedSecretKey, error) {
	return xprv.DeriveChildRaw(index.ToRaw())
}

// DeriveChildRaw derives a hardened or non-hardened child ExtendedSecretKey at rawIndex.
func (xprv *ExtendedSecretKey) DeriveChildRaw(rawIndex uint32) (*ExtendedSecretKey, error) {
	out := decaf448.AllocSecretBuffer(ExtendedKeyLen)
	var rc int
	err := xprv.WithPtr(func(parentPtr unsafe.Pointer) error {
		return out.WithPtr(errClosedExtendedSecretKey, func(outPtr unsafe.Pointer) error {
			rc = FfiBip32DeriveXprv(outPtr, parentPtr, rawIndex)
			return nil
		})
	})
	if err != nil {
		out.Close()
		return nil, err
	}
	if rc != StatusOK {
		out.Close()
		return nil, ErrorFromProtoStatus(rc, false)
	}
	return &ExtendedSecretKey{secret: out}, nil
}

// DerivePath iteratively derives a descendant ExtendedSecretKey along path, wiping intermediate keys.
func (xprv *ExtendedSecretKey) DerivePath(path []ChildIndex) (*ExtendedSecretKey, error) {
	current, err := xprv.Clone()
	if err != nil {
		return nil, err
	}
	for _, step := range path {
		next, err := current.DeriveChild(step)
		current.Close()
		if err != nil {
			return nil, err
		}
		current = next
	}
	return current, nil
}

// DerivePathRaw iteratively derives a descendant ExtendedSecretKey along raw 32-bit indices, wiping intermediate keys.
func (xprv *ExtendedSecretKey) DerivePathRaw(path []uint32) (*ExtendedSecretKey, error) {
	steps := make([]ChildIndex, len(path))
	for i, r := range path {
		steps[i] = ChildIndexFromRaw(r)
	}
	return xprv.DerivePath(steps)
}

// DerivePathStr derives a descendant ExtendedSecretKey along a BIP-32 path string (e.g. "m/44'/0'/0/7").
func (xprv *ExtendedSecretKey) DerivePathStr(path string) (*ExtendedSecretKey, error) {
	steps, err := ParseDerivationPath(path)
	if err != nil {
		return nil, err
	}
	return xprv.DerivePath(steps)
}

// Sign signs a 32-byte digest with xprv's secret key and optional 32-byte auxRand (nil for deterministic).
func (xprv *ExtendedSecretKey) Sign(digest []byte, auxRand []byte) (Signature, error) {
	var out Signature
	err := xprv.WithPtr(func(xprvPtr unsafe.Pointer) error {
		var signErr error
		out, signErr = signSeckeyPtr(xprvPtr, digest, auxRand)
		return signErr
	})
	if err != nil {
		return Signature{}, err
	}
	return out, nil
}

// SignDeterministic signs a 32-byte digest deterministically (auxRand == nil).
func (xprv *ExtendedSecretKey) SignDeterministic(digest []byte) (Signature, error) {
	return xprv.Sign(digest, nil)
}

// SignHedged signs a 32-byte digest hedged with 32 bytes of auxiliary randomness.
func (xprv *ExtendedSecretKey) SignHedged(digest []byte, auxRand []byte) (Signature, error) {
	if err := RequireFixedBytes(auxRand, AuxRandLen); err != nil {
		return Signature{}, err
	}
	return xprv.Sign(digest, auxRand)
}

// Clone returns an independent off-heap copy of xprv.
func (xprv *ExtendedSecretKey) Clone() (*ExtendedSecretKey, error) {
	if xprv == nil {
		return nil, errClosedExtendedSecretKey
	}
	dup, err := xprv.secret.CloneTo(errClosedExtendedSecretKey)
	if err != nil {
		return nil, err
	}
	return &ExtendedSecretKey{secret: dup}, nil
}

// Equal compares xprv and other in constant time across all 88 bytes. Closed or nil keys never compare equal.
func (xprv *ExtendedSecretKey) Equal(other *ExtendedSecretKey) bool {
	if xprv == nil || other == nil || xprv.IsClosed() || other.IsClosed() {
		return false
	}
	if xprv == other {
		return true
	}
	a, errA := xprv.ToBytes()
	if errA != nil {
		return false
	}
	defer Zeroize(a)
	b, errB := other.ToBytes()
	if errB != nil {
		return false
	}
	defer Zeroize(b)
	return CtEq(a, b)
}

// Zeroize deterministically wipes all 88 bytes (secret key + chain code) via decaf448_zeroize.
func (xprv *ExtendedSecretKey) Zeroize() {
	if xprv != nil && xprv.secret != nil {
		xprv.secret.Zeroize()
	}
}

// Close implements io.Closer by wiping xprv's off-heap buffer.
func (xprv *ExtendedSecretKey) Close() error {
	xprv.Zeroize()
	return nil
}

// String redacts live extended secret keys and marks closed keys.
func (xprv *ExtendedSecretKey) String() string {
	if xprv.IsClosed() {
		return "ExtendedSecretKey([ZEROIZED])"
	}
	return "ExtendedSecretKey([REDACTED])"
}

// GoString implements fmt.GoStringer with redacted output.
func (xprv *ExtendedSecretKey) GoString() string {
	return xprv.String()
}

// ExtendedPublicKeyFromExtendedSecret derives the ExtendedPublicKey corresponding to xprv.
func ExtendedPublicKeyFromExtendedSecret(xprv *ExtendedSecretKey) (ExtendedPublicKey, error) {
	var out ExtendedPublicKey
	var rc int
	err := xprv.WithPtr(func(xprvPtr unsafe.Pointer) error {
		rc = FfiBip32XpubFromXprv(unsafe.Pointer(&out.raw[0]), xprvPtr)
		runtime.KeepAlive(&out)
		return nil
	})
	if err != nil {
		return ExtendedPublicKey{}, err
	}
	if rc != StatusOK {
		return ExtendedPublicKey{}, ErrorFromProtoStatus(rc, false)
	}
	return out, nil
}

// ExtendedPublicKeyFromParts combines a validated PublicKey and ChainCode into an ExtendedPublicKey.
func ExtendedPublicKeyFromParts(pubkey PublicKey, chainCode ChainCode) ExtendedPublicKey {
	var out ExtendedPublicKey
	pkArr := pubkey.BytesArray()
	copy(out.raw[:PublicKeyLen], pkArr[:])
	copy(out.raw[PublicKeyLen:], chainCode.raw[:])
	return out
}

// ExtendedPublicKeyFromBytes validates and parses an 88-byte ExtendedPublicKey (pubkey[56] || chain_code[32]).
func ExtendedPublicKeyFromBytes(b []byte) (ExtendedPublicKey, error) {
	if err := RequireFixedBytes(b, ExtendedKeyLen); err != nil {
		return ExtendedPublicKey{}, err
	}
	pk, err := PublicKeyFromBytes(b[:PublicKeyLen])
	if err != nil {
		return ExtendedPublicKey{}, err
	}
	cc, err := ChainCodeFromBytes(b[PublicKeyLen:])
	if err != nil {
		return ExtendedPublicKey{}, err
	}
	return ExtendedPublicKeyFromParts(pk, cc), nil
}

// ExtendedPublicKeyFromHex decodes a 176-character hexadecimal string into a validated ExtendedPublicKey.
func ExtendedPublicKeyFromHex(hexStr string) (ExtendedPublicKey, error) {
	decoded, err := DecodeHex(hexStr, ExtendedKeyLen, false)
	if err != nil {
		return ExtendedPublicKey{}, err
	}
	return ExtendedPublicKeyFromBytes(decoded)
}

// Bytes returns a fresh 88-byte slice copy (pubkey[56] || chain_code[32]).
func (xpub ExtendedPublicKey) Bytes() []byte {
	out := make([]byte, ExtendedKeyLen)
	copy(out, xpub.raw[:])
	return out
}

// BytesArray returns the 88-byte serialized ExtendedPublicKey by value.
func (xpub ExtendedPublicKey) BytesArray() [ExtendedKeyLen]byte {
	return xpub.raw
}

// MarshalBinary implements encoding.BinaryMarshaler.
func (xpub ExtendedPublicKey) MarshalBinary() ([]byte, error) {
	return xpub.Bytes(), nil
}

// UnmarshalBinary implements encoding.BinaryUnmarshaler.
func (xpub *ExtendedPublicKey) UnmarshalBinary(data []byte) error {
	parsed, err := ExtendedPublicKeyFromBytes(data)
	if err != nil {
		return err
	}
	*xpub = parsed
	return nil
}

// Hex encodes xpub as lowercase hexadecimal.
func (xpub ExtendedPublicKey) Hex() string {
	return EncodeHexLower(xpub.raw[:])
}

// UpperHex encodes xpub as uppercase hexadecimal.
func (xpub ExtendedPublicKey) UpperHex() string {
	return EncodeHexUpper(xpub.raw[:])
}

// TryPublicKey validates and returns the 56-byte PublicKey embedded in xpub.
func (xpub ExtendedPublicKey) TryPublicKey() (PublicKey, error) {
	return PublicKeyFromBytes(xpub.raw[:PublicKeyLen])
}

// PublicKey returns the 56-byte PublicKey embedded in xpub. Panics if xpub is zero-initialized.
func (xpub ExtendedPublicKey) PublicKey() PublicKey {
	pk, err := xpub.TryPublicKey()
	if err != nil {
		panic(err)
	}
	return pk
}

// PublicKeyBytes returns a fresh 56-byte copy of the embedded public key encoding.
func (xpub ExtendedPublicKey) PublicKeyBytes() []byte {
	out := make([]byte, PublicKeyLen)
	copy(out, xpub.raw[:PublicKeyLen])
	return out
}

// ChainCode returns the 32-byte ChainCode bound to xpub.
func (xpub ExtendedPublicKey) ChainCode() ChainCode {
	var cc ChainCode
	copy(cc.raw[:], xpub.raw[PublicKeyLen:])
	return cc
}

// DeriveChild derives a non-hardened child ExtendedPublicKey at index.
func (xpub ExtendedPublicKey) DeriveChild(index ChildIndex) (ExtendedPublicKey, error) {
	return xpub.DeriveChildRaw(index.ToRaw())
}

// DeriveChildRaw derives a non-hardened child ExtendedPublicKey at rawIndex (< HardenedBit).
func (xpub ExtendedPublicKey) DeriveChildRaw(rawIndex uint32) (ExtendedPublicKey, error) {
	parent := xpub.raw
	var out ExtendedPublicKey
	rc := FfiBip32DeriveXpub(unsafe.Pointer(&out.raw[0]), unsafe.Pointer(&parent[0]), rawIndex)
	runtime.KeepAlive(&parent)
	runtime.KeepAlive(&out)
	if rc != StatusOK {
		return ExtendedPublicKey{}, ErrorFromProtoStatus(rc, true)
	}
	return out, nil
}

// DeriveChildWithTweak derives a non-hardened child ExtendedPublicKey together with its additive Tweak at index.
func (xpub ExtendedPublicKey) DeriveChildWithTweak(index ChildIndex) (ExtendedPublicKey, *Tweak, error) {
	return xpub.DeriveChildRawWithTweak(index.ToRaw())
}

// DeriveChildRawWithTweak derives a non-hardened child ExtendedPublicKey together with its additive Tweak at rawIndex.
func (xpub ExtendedPublicKey) DeriveChildRawWithTweak(rawIndex uint32) (ExtendedPublicKey, *Tweak, error) {
	parent := xpub.raw
	var out ExtendedPublicKey
	var tweakRaw [TweakLen]byte
	defer Zeroize(tweakRaw[:])

	rc := FfiBip32DeriveXpubTweak(
		unsafe.Pointer(&out.raw[0]),
		unsafe.Pointer(&tweakRaw[0]),
		unsafe.Pointer(&parent[0]),
		rawIndex,
	)
	runtime.KeepAlive(&parent)
	runtime.KeepAlive(&out)
	runtime.KeepAlive(&tweakRaw)
	if rc != StatusOK {
		return ExtendedPublicKey{}, nil, ErrorFromProtoStatus(rc, true)
	}
	tw, err := TweakFromBytes(tweakRaw[:])
	if err != nil {
		return ExtendedPublicKey{}, nil, err
	}
	return out, tw, nil
}

// DerivePath iteratively derives a descendant ExtendedPublicKey along path.
func (xpub ExtendedPublicKey) DerivePath(path []ChildIndex) (ExtendedPublicKey, error) {
	current := xpub
	for _, step := range path {
		next, err := current.DeriveChild(step)
		if err != nil {
			return ExtendedPublicKey{}, err
		}
		current = next
	}
	return current, nil
}

// DerivePathRaw iteratively derives a descendant ExtendedPublicKey along raw 32-bit indices.
func (xpub ExtendedPublicKey) DerivePathRaw(path []uint32) (ExtendedPublicKey, error) {
	steps := make([]ChildIndex, len(path))
	for i, r := range path {
		steps[i] = ChildIndexFromRaw(r)
	}
	return xpub.DerivePath(steps)
}

// DerivePathStr derives a descendant ExtendedPublicKey along a non-hardened BIP-32 path string.
func (xpub ExtendedPublicKey) DerivePathStr(path string) (ExtendedPublicKey, error) {
	steps, err := ParseDerivationPath(path)
	if err != nil {
		return ExtendedPublicKey{}, err
	}
	return xpub.DerivePath(steps)
}

// Verify verifies a Schnorr signature over digest against xpub's public key.
func (xpub ExtendedPublicKey) Verify(digest []byte, sig Signature) error {
	pk, err := xpub.TryPublicKey()
	if err != nil {
		return err
	}
	return Verify(pk, digest, sig)
}

// Equal compares xpub and other in constant time.
func (xpub ExtendedPublicKey) Equal(other ExtendedPublicKey) bool {
	return CtEq(xpub.raw[:], other.raw[:])
}

// Compare compares xpub and other in unsigned byte-lexicographical order (-1, 0, +1).
func (xpub ExtendedPublicKey) Compare(other ExtendedPublicKey) int {
	return CompareUnsignedLex(xpub.raw[:], other.raw[:])
}

// String returns the lowercase hexadecimal encoding of xpub.
func (xpub ExtendedPublicKey) String() string {
	return xpub.Hex()
}

// ToExtendedPublic extracts the ExtendedPublicKey corresponding to xprv.
func ToExtendedPublic(xprv *ExtendedSecretKey) (ExtendedPublicKey, error) {
	return ExtendedPublicKeyFromExtendedSecret(xprv)
}

// DeriveChildSecret derives a hardened or non-hardened child ExtendedSecretKey from parent at index.
func DeriveChildSecret(parent *ExtendedSecretKey, index ChildIndex) (*ExtendedSecretKey, error) {
	return parent.DeriveChild(index)
}

// DeriveChildSecretRaw derives a hardened or non-hardened child ExtendedSecretKey from parent at rawIndex.
func DeriveChildSecretRaw(parent *ExtendedSecretKey, rawIndex uint32) (*ExtendedSecretKey, error) {
	return parent.DeriveChildRaw(rawIndex)
}

// DeriveChildPublic derives a non-hardened child ExtendedPublicKey from parent at index.
func DeriveChildPublic(parent ExtendedPublicKey, index ChildIndex) (ExtendedPublicKey, error) {
	return parent.DeriveChild(index)
}

// DeriveChildPublicRaw derives a non-hardened child ExtendedPublicKey from parent at rawIndex.
func DeriveChildPublicRaw(parent ExtendedPublicKey, rawIndex uint32) (ExtendedPublicKey, error) {
	return parent.DeriveChildRaw(rawIndex)
}

// DeriveChildPublicWithTweak derives a non-hardened child ExtendedPublicKey and its intermediate additive Tweak.
func DeriveChildPublicWithTweak(parent ExtendedPublicKey, index ChildIndex) (ExtendedPublicKey, *Tweak, error) {
	return parent.DeriveChildWithTweak(index)
}

// DeriveChildPublicRawWithTweak derives a non-hardened child ExtendedPublicKey and its intermediate additive Tweak.
func DeriveChildPublicRawWithTweak(parent ExtendedPublicKey, rawIndex uint32) (ExtendedPublicKey, *Tweak, error) {
	return parent.DeriveChildRawWithTweak(rawIndex)
}
