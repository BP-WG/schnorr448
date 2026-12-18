package schnorr448

import (
	"fmt"

	decaf448 "github.com/cyphernet-labs/decaf448.zig/go"
)

// ErrorCode identifies the specific Decaf448 or Schnorr448 validation, derivation, or protocol failure.
type ErrorCode = decaf448.ErrorCode

// Error represents a typed failure returned by Decaf448, Schnorr, BIP-32, or MuSig2* operations.
//
// Aliases decaf448.Error directly so errors.Is and errors.As work uniformly across
// both core group/key operations and higher-level protocol operations.
type Error = decaf448.Error

// Error codes shared with decaf448 plus Schnorr448 protocol error codes.
const (
	CodeInvalidScalar        ErrorCode = decaf448.CodeInvalidScalar
	CodeInvalidElement       ErrorCode = decaf448.CodeInvalidElement
	CodeInvalidSecretKey     ErrorCode = decaf448.CodeInvalidSecretKey
	CodeInvalidPublicKey     ErrorCode = decaf448.CodeInvalidPublicKey
	CodeInvalidTweak         ErrorCode = decaf448.CodeInvalidTweak
	CodeInvalidLength        ErrorCode = decaf448.CodeInvalidLength
	CodeInvalidHex           ErrorCode = decaf448.CodeInvalidHex
	CodeInvalidSignature     ErrorCode = "INVALID_SIGNATURE"
	CodeVerificationFailed   ErrorCode = "VERIFICATION_FAILED"
	CodeInvalidSeed          ErrorCode = "INVALID_SEED"
	CodeHardenedPublic       ErrorCode = "HARDENED_PUBLIC_DERIVATION"
	CodeDerivationFailed     ErrorCode = "DERIVATION_FAILED"
	CodeInvalidSignerCount   ErrorCode = "INVALID_SIGNER_COUNT"
	CodeInvalidNonce         ErrorCode = "INVALID_NONCE"
	CodeInvalidContext       ErrorCode = "INVALID_CONTEXT"
	CodeInvalidPartialSig    ErrorCode = "INVALID_PARTIAL_SIG"
	CodeInvalidExtraInput    ErrorCode = "INVALID_EXTRA_INPUT"
	CodeInvalidChildIndex    ErrorCode = "INVALID_CHILD_INDEX"
	CodeHardenedPublicDerive ErrorCode = CodeHardenedPublic
)

// Sentinel errors for errors.Is checks across core and protocol operations.
var (
	ErrInvalidScalar            = decaf448.ErrInvalidScalar
	ErrInvalidElement           = decaf448.ErrInvalidElement
	ErrInvalidSecretKey         = decaf448.ErrInvalidSecretKey
	ErrInvalidPublicKey         = decaf448.ErrInvalidPublicKey
	ErrInvalidTweak             = decaf448.ErrInvalidTweak
	ErrInvalidLength            = decaf448.ErrInvalidLength
	ErrInvalidHex               = decaf448.ErrInvalidHex
	ErrInvalidSignature         = decaf448.NewError(CodeInvalidSignature, "invalid Schnorr signature encoding (non-canonical R or s >= l)")
	ErrVerificationFailed       = decaf448.NewError(CodeVerificationFailed, "Schnorr signature verification failed")
	ErrInvalidSeed              = decaf448.NewError(CodeInvalidSeed, "BIP-32 seed must be at least 16 bytes")
	ErrHardenedPublicDerivation = decaf448.NewError(CodeHardenedPublic, "cannot derive hardened child index from extended public key")
	ErrDerivationFailed         = decaf448.NewError(CodeDerivationFailed, "derived key, aggregate key, or nonce cancelled to zero/identity")
	ErrInvalidSignerCount       = decaf448.NewError(CodeInvalidSignerCount, "invalid MuSig2* signer, nonce, or partial-signature count")
	ErrInvalidNonce             = decaf448.NewError(CodeInvalidNonce, "invalid MuSig2* nonce (non-canonical, identity, zeroed, or mismatched)")
	ErrInvalidContext           = decaf448.NewError(CodeInvalidContext, "invalid MuSig2* key-aggregation context or signing session")
	ErrInvalidPartialSig        = decaf448.NewError(CodeInvalidPartialSig, "invalid MuSig2* partial signature scalar (non-canonical >= l)")
	ErrInvalidExtraInput        = decaf448.NewError(CodeInvalidExtraInput, "MuSig2* extra_in length exceeds UINT32_MAX")
	ErrInvalidChildIndex        = decaf448.NewError(CodeInvalidChildIndex, "invalid BIP-32 child index or derivation path")
)

// NewError constructs a typed *Error with a custom message.
func NewError(code ErrorCode, message string) *Error {
	return decaf448.NewError(code, message)
}

// InvalidLengthError constructs an ErrInvalidLength error recording expected and actual byte counts.
func InvalidLengthError(expected, actual int) *Error {
	return decaf448.InvalidLengthError(expected, actual)
}

// ErrorFromProtoStatus converts a negative schnorr448_status_t C ABI return code into a typed Go error.
func ErrorFromProtoStatus(rc int, keyIsPublic bool) error {
	switch rc {
	case StatusOK:
		return nil
	case ErrCodeInvalidKey:
		if keyIsPublic {
			return ErrInvalidPublicKey
		}
		return ErrInvalidSecretKey
	case ErrCodeInvalidTweak:
		return ErrInvalidTweak
	case ErrCodeInvalidScalar:
		return ErrInvalidScalar
	case ErrCodeInvalidElement:
		return ErrInvalidElement
	case ErrCodeInvalidSig:
		return ErrInvalidSignature
	case ErrCodeVerifyFailed:
		return ErrVerificationFailed
	case ErrCodeInvalidSeed:
		return ErrInvalidSeed
	case ErrCodeHardenedPub:
		return ErrHardenedPublicDerivation
	case ErrCodeDerivation:
		return ErrDerivationFailed
	case ErrCodeInvalidSignerCount:
		return ErrInvalidSignerCount
	case ErrCodeInvalidNonce:
		return ErrInvalidNonce
	case ErrCodeInvalidContext:
		return ErrInvalidContext
	case ErrCodeInvalidPartialSig:
		return ErrInvalidPartialSig
	case ErrCodeInvalidExtraIn:
		return ErrInvalidExtraInput
	default:
		return fmt.Errorf("unexpected libschnorr448 status code: %d", rc)
	}
}
