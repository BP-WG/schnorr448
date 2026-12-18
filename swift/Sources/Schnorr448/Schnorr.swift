@_exported import Decaf448
internal import _CSchnorr448
import Foundation

/// Canonical `(R || s)` Schnorr signature length in bytes (`112`).
public let signatureLength: Int = Int(SCHNORR448_SIG_LEN)

/// Fixed pre-hashed message digest length in bytes (`32`).
public let digestLength: Int = Int(SCHNORR448_DIGEST_LEN)

/// Auxiliary randomness length in bytes (`32`).
public let auxRandLength: Int = Int(SCHNORR448_AUX_RAND_LEN)

/// Canonical 112-byte Schnorr signature `(R || s)` over Decaf448.
public struct Signature: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    internal var raw: schnorr448_sig_t

    internal init(raw: schnorr448_sig_t) {
        self.raw = raw
    }

    /// Validates and constructs a canonical 112-byte `(R || s)` Schnorr signature.
    public init(bytes: some ContiguousBytes) throws(Schnorr448Error) {
        let sig = try bytesToCStruct(bytes, expectedLength: signatureLength, into: schnorr448_sig_t.self)
        let rawBytes = cStructToBytes(sig)
        let rOk = isValidDecaf { try Element.validate(Array(rawBytes[0..<elementLength])) }
        let sOk = isValidDecaf { try Scalar.validate(Array(rawBytes[elementLength..<signatureLength])) }
        guard rOk && sOk else {
            throw .invalidSignature
        }
        self.raw = sig
    }

    /// Constructs a signature from raw 56-byte `r` and `s` components, validating both.
    public init(r: some ContiguousBytes, s: some ContiguousBytes) throws(Schnorr448Error) {
        let rElem = try bytesToCStruct(r, expectedLength: elementLength, into: decaf448_element_t.self)
        let sScal = try bytesToCStruct(s, expectedLength: scalarLength, into: decaf448_scalar_t.self)
        var combined = [UInt8]()
        combined.reserveCapacity(signatureLength)
        combined.append(contentsOf: cStructToBytes(rElem))
        combined.append(contentsOf: cStructToBytes(sScal))
        try self.init(bytes: combined)
    }

    /// Parses a canonical 112-byte signature from a 224-character hex string.
    public init(hex: String) throws(Schnorr448Error) {
        let decoded = try decodeSchnorrHex(hex, expectedByteLength: signatureLength, wipeOnError: false)
        try self.init(bytes: decoded)
    }

    /// Returns the canonical 112-byte `(R || s)` signature encoding.
    public var bytes: [UInt8] {
        cStructToBytes(raw)
    }

    /// Returns the 56-byte canonical nonce commitment `R` (`bytes[0..<56]`).
    public var rBytes: [UInt8] {
        Array(bytes[0..<elementLength])
    }

    /// Returns the 56-byte canonical response scalar `s` (`bytes[56..<112]`).
    public var sBytes: [UInt8] {
        Array(bytes[elementLength..<signatureLength])
    }

    /// Returns the nonce commitment `R` as a validated Decaf448 `Element`.
    public var rElement: Element {
        try! Element(bytes: rBytes)
    }

    /// Returns the response scalar `s` as a validated `Scalar`.
    public var sScalar: Scalar {
        var rawS = sBytes
        defer { zeroize(&rawS) }
        return try! Scalar(bytes: rawS)
    }

    /// Formats the canonical encoding as lowercase (or uppercase) hexadecimal.
    public func hexString(uppercase: Bool = false) -> String {
        encodeHex(bytes, uppercase: uppercase)
    }

    public static func == (lhs: Signature, rhs: Signature) -> Bool {
        constantTimeEqual(lhs.bytes, rhs.bytes)
    }

    public static func < (lhs: Signature, rhs: Signature) -> Bool {
        lhs.bytes.lexicographicallyPrecedes(rhs.bytes)
    }

    public func hash(into hasher: inout Hasher) {
        withUnsafeBytes(of: raw) { hasher.combine(bytes: $0) }
    }

    public var description: String {
        hexString(uppercase: false)
    }

    public var debugDescription: String {
        "Signature(\(description))"
    }
}

internal func signSecretKeyPointer(
    _ skPtr: UnsafePointer<decaf448_seckey_t>,
    digest: some ContiguousBytes,
    auxRand: (some ContiguousBytes)?
) throws(Schnorr448Error) -> Signature {
    var rawDigest = try bytesToCStruct(digest, expectedLength: digestLength, into: schnorr448_digest_t.self)
    var outSig = schnorr448_sig_t()

    let rc: Int32
    if let aux = auxRand {
        var rawAux = try bytesToCStruct(aux, expectedLength: auxRandLength, into: schnorr448_aux_rand_t.self)
        defer { zeroizeCStruct(&rawAux) }
        rc = schnorr448_sign(&outSig, skPtr, &rawDigest, &rawAux)
    } else {
        rc = schnorr448_sign(&outSig, skPtr, &rawDigest, nil)
    }

    if rc != SCHNORR448_OK.rawValue {
        throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: false)
    }
    return Signature(raw: outSig)
}

internal func schnorrVerify(
    publicKey: PublicKey,
    digest: some ContiguousBytes,
    signature: Signature
) throws(Schnorr448Error) {
    var rawPk = publicKeyToCStruct(publicKey)
    var rawDigest = try bytesToCStruct(digest, expectedLength: digestLength, into: schnorr448_digest_t.self)
    var rawSig = signature.raw
    let rc = schnorr448_verify(&rawPk, &rawDigest, &rawSig)
    if rc != SCHNORR448_OK.rawValue {
        throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
    }
}

/// Produces a 112-byte hedged deterministic Schnorr `Signature` over a 32-byte `digest`.
public func sign(
    secretKey: SecretKey,
    digest: some ContiguousBytes,
    auxRand: (some ContiguousBytes)? = Optional<[UInt8]>.none
) throws(Schnorr448Error) -> Signature {
    try secretKey.sign(digest: digest, auxRand: auxRand)
}

/// Strictly verifies a 112-byte `(R || s)` Schnorr `Signature` over a 32-byte `digest`.
public func verify(
    publicKey: PublicKey,
    digest: some ContiguousBytes,
    signature: Signature
) throws(Schnorr448Error) {
    try schnorrVerify(publicKey: publicKey, digest: digest, signature: signature)
}

/// Verifies raw unparsed public key (`56` B) and signature (`112` B) byte sequences over a 32-byte `digest`.
public func verifyRaw(
    publicKeyBytes: some ContiguousBytes,
    digest: some ContiguousBytes,
    signatureBytes: some ContiguousBytes
) throws(Schnorr448Error) {
    var rawPk = try bytesToCStruct(publicKeyBytes, expectedLength: publicKeyLength, into: decaf448_pubkey_t.self)
    var rawDigest = try bytesToCStruct(digest, expectedLength: digestLength, into: schnorr448_digest_t.self)
    var rawSig = try bytesToCStruct(signatureBytes, expectedLength: signatureLength, into: schnorr448_sig_t.self)
    let rc = schnorr448_verify(&rawPk, &rawDigest, &rawSig)
    if rc != SCHNORR448_OK.rawValue {
        throw Schnorr448Error.fromProtoStatus(rc, keyIsPublic: true)
    }
}

// ============================================================================
// Schnorr Signing & Verification Extensions on `Decaf448` Key Types
// ============================================================================

extension SecretKey {
    /// Signs a 32-byte pre-hashed `digest` using hedged deterministic Schnorr signing.
    public func sign(
        digest: some ContiguousBytes,
        auxRand: (some ContiguousBytes)? = Optional<[UInt8]>.none
    ) throws(Schnorr448Error) -> Signature {
        try withSecretKeyCStruct(self) { ptr throws(Schnorr448Error) in
            try signSecretKeyPointer(ptr, digest: digest, auxRand: auxRand)
        }
    }

    /// Signs a 32-byte `digest` deterministically (`auxRand = nil`).
    public func signDeterministic(digest: some ContiguousBytes) throws(Schnorr448Error) -> Signature {
        try sign(digest: digest, auxRand: Optional<[UInt8]>.none)
    }

    /// Signs a 32-byte `digest` hedged with 32 bytes of auxiliary randomness `auxRand`.
    public func signHedged(
        digest: some ContiguousBytes,
        auxRand: some ContiguousBytes
    ) throws(Schnorr448Error) -> Signature {
        try sign(digest: digest, auxRand: Optional(auxRand))
    }
}

extension PublicKey {
    /// Strictly verifies a 112-byte Schnorr `Signature` over a 32-byte `digest`.
    public func verify(
        digest: some ContiguousBytes,
        signature: Signature
    ) throws(Schnorr448Error) {
        try schnorrVerify(publicKey: self, digest: digest, signature: signature)
    }
}

extension KeyPair {
    /// Signs a 32-byte pre-hashed `digest` using this key pair's secret key.
    public func sign(
        digest: some ContiguousBytes,
        auxRand: (some ContiguousBytes)? = Optional<[UInt8]>.none
    ) throws(Schnorr448Error) -> Signature {
        try secretKey.sign(digest: digest, auxRand: auxRand)
    }

    /// Signs a 32-byte `digest` deterministically (`auxRand = nil`).
    public func signDeterministic(digest: some ContiguousBytes) throws(Schnorr448Error) -> Signature {
        try secretKey.signDeterministic(digest: digest)
    }

    /// Signs a 32-byte `digest` hedged with 32 bytes of auxiliary randomness `auxRand`.
    public func signHedged(
        digest: some ContiguousBytes,
        auxRand: some ContiguousBytes
    ) throws(Schnorr448Error) -> Signature {
        try secretKey.signHedged(digest: digest, auxRand: auxRand)
    }

    /// Strictly verifies a 112-byte Schnorr `Signature` over `digest` against this key pair's public key.
    public func verify(
        digest: some ContiguousBytes,
        signature: Signature
    ) throws(Schnorr448Error) {
        try publicKey.verify(digest: digest, signature: signature)
    }
}
