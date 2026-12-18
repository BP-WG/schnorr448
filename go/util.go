package schnorr448

import (
	"math/big"
	"unsafe"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

// Re-exported core Decaf448 types from github.com/cyphernet-labs/decaf448.zig/go (zero wrapper duplication).
type (
	Scalar       = decaf448.Scalar
	Element      = decaf448.Element
	SecretKey    = decaf448.SecretKey
	PublicKey    = decaf448.PublicKey
	Tweak        = decaf448.Tweak
	KeyPair      = decaf448.KeyPair
	Keypair      = decaf448.Keypair
	SecretBuffer = decaf448.SecretBuffer
	PlatformInfo = decaf448.PlatformInfo
)

// Re-exported core Decaf448 encoded byte lengths.
const (
	ScalarLen     = decaf448.ScalarLen
	WideScalarLen = decaf448.WideScalarLen
	ElementLen    = decaf448.ElementLen
	SecretKeyLen  = decaf448.SecretKeyLen
	PublicKeyLen  = decaf448.PublicKeyLen
	TweakLen      = decaf448.TweakLen
)

// Re-exported Scalar constructors and validators.
func ScalarZero() *Scalar                              { return decaf448.ScalarZero() }
func ScalarOne() *Scalar                               { return decaf448.ScalarOne() }
func ScalarFromUint64(value uint64) *Scalar            { return decaf448.ScalarFromUint64(value) }
func ScalarFromBigInt(value *big.Int) (*Scalar, error) { return decaf448.ScalarFromBigInt(value) }
func ValidateScalar(b []byte) error                    { return decaf448.ValidateScalar(b) }
func ScalarFromBytes(b []byte) (*Scalar, error)        { return decaf448.ScalarFromBytes(b) }
func ScalarFromWideBytes(w []byte) (*Scalar, error)    { return decaf448.ScalarFromWideBytes(w) }
func ScalarFromBytesWide(w []byte) (*Scalar, error)    { return decaf448.ScalarFromBytesWide(w) }
func ScalarFromHex(hexStr string) (*Scalar, error)     { return decaf448.ScalarFromHex(hexStr) }

// Re-exported Element constructors and validators.
func ElementIdentity() Element                      { return decaf448.ElementIdentity() }
func ElementGenerator() Element                     { return decaf448.ElementGenerator() }
func ValidateElement(b []byte) error                { return decaf448.ValidateElement(b) }
func DecodeElement(b []byte) (Element, error)       { return decaf448.DecodeElement(b) }
func ElementFromBytes(b []byte) (Element, error)    { return decaf448.ElementFromBytes(b) }
func ElementFromHex(hexStr string) (Element, error) { return decaf448.ElementFromHex(hexStr) }
func ScalarMulBase(scalar *Scalar) Element          { return decaf448.ScalarMulBase(scalar) }

// Re-exported Tweak, SecretKey, PublicKey, and KeyPair constructors and ordering helpers.
func TweakZero() *Tweak                              { return decaf448.TweakZero() }
func ValidateTweak(b []byte) error                   { return decaf448.ValidateTweak(b) }
func TweakFromBytes(b []byte) (*Tweak, error)        { return decaf448.TweakFromBytes(b) }
func TweakFromWideBytes(w []byte) (*Tweak, error)    { return decaf448.TweakFromWideBytes(w) }
func TweakFromBytesWide(w []byte) (*Tweak, error)    { return decaf448.TweakFromBytesWide(w) }
func TweakFromScalar(scalar *Scalar) (*Tweak, error) { return decaf448.TweakFromScalar(scalar) }
func TweakFromHex(hexStr string) (*Tweak, error)     { return decaf448.TweakFromHex(hexStr) }

func ValidateSecretKey(b []byte) error                    { return decaf448.ValidateSecretKey(b) }
func SecretKeyFromBytes(b []byte) (*SecretKey, error)     { return decaf448.SecretKeyFromBytes(b) }
func SecretKeyFromWideBytes(w []byte) (*SecretKey, error) { return decaf448.SecretKeyFromWideBytes(w) }
func SecretKeyFromBytesWide(w []byte) (*SecretKey, error) { return decaf448.SecretKeyFromBytesWide(w) }
func SecretKeyFromScalar(scalar *Scalar) (*SecretKey, error) {
	return decaf448.SecretKeyFromScalar(scalar)
}
func SecretKeyFromHex(hexStr string) (*SecretKey, error) { return decaf448.SecretKeyFromHex(hexStr) }

func ValidatePublicKey(b []byte) error { return decaf448.ValidatePublicKey(b) }
func PublicKeyFromSecretKey(sk *SecretKey) (PublicKey, error) {
	return decaf448.PublicKeyFromSecretKey(sk)
}
func PublicKeyFromBytes(b []byte) (PublicKey, error)    { return decaf448.PublicKeyFromBytes(b) }
func PublicKeyFromHex(hexStr string) (PublicKey, error) { return decaf448.PublicKeyFromHex(hexStr) }
func PublicKeyFromElement(elem Element) (PublicKey, error) {
	return decaf448.PublicKeyFromElement(elem)
}
func TryPublicKeyFromElement(elem Element) (PublicKey, error) {
	return decaf448.TryPublicKeyFromElement(elem)
}

func KeyPairFromSecretKey(sk *SecretKey) (*KeyPair, error) { return decaf448.KeyPairFromSecretKey(sk) }
func KeyPairFromBytes(b []byte) (*KeyPair, error)          { return decaf448.KeyPairFromBytes(b) }
func KeyPairFromWideBytes(w []byte) (*KeyPair, error)      { return decaf448.KeyPairFromWideBytes(w) }
func KeyPairFromBytesWide(w []byte) (*KeyPair, error)      { return decaf448.KeyPairFromBytesWide(w) }
func KeyPairFromHex(hexStr string) (*KeyPair, error)       { return decaf448.KeyPairFromHex(hexStr) }

func OrderPublicKeys(a, b PublicKey) (PublicKey, PublicKey) { return decaf448.OrderPublicKeys(a, b) }
func SortPublicKeysInPlace(pubkeys []PublicKey)             { decaf448.SortPublicKeysInPlace(pubkeys) }
func SortPublicKeys(pubkeys []PublicKey) []PublicKey        { return decaf448.SortPublicKeys(pubkeys) }

// Re-exported constant-time, memory-wiping, and hex helpers from decaf448.
func Zeroize(b []byte)                          { decaf448.Zeroize(b) }
func ZeroizePtr(ptr unsafe.Pointer, n uintptr)  { decaf448.ZeroizePtr(ptr, n) }
func ConstantTimeEqual(a, b []byte) bool        { return decaf448.ConstantTimeEqual(a, b) }
func CtEq(a, b []byte) bool                     { return decaf448.CtEq(a, b) }
func ConstantTimeIsZero(b []byte) bool          { return decaf448.ConstantTimeIsZero(b) }
func CtIsZero(b []byte) bool                    { return decaf448.CtIsZero(b) }
func CompareUnsignedLex(a, b []byte) int        { return decaf448.CompareUnsignedLex(a, b) }
func EncodeHex(b []byte, uppercase bool) string { return decaf448.EncodeHex(b, uppercase) }
func EncodeHexLower(b []byte) string            { return decaf448.EncodeHexLower(b) }
func EncodeHexUpper(b []byte) string            { return decaf448.EncodeHexUpper(b) }
func DecodeHex(hexStr string, expectedByteLen int, wipeOnError bool) ([]byte, error) {
	return decaf448.DecodeHex(hexStr, expectedByteLen, wipeOnError)
}
func RequireFixedBytes(b []byte, expectedLen int) error {
	return decaf448.RequireFixedBytes(b, expectedLen)
}
func DetectPlatform() (PlatformInfo, error) {
	return decaf448.DetectPlatform()
}
