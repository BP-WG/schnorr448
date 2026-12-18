@_exported import Decaf448
internal import _CSchnorr448
import Foundation

@inline(__always)
internal func zeroizeCStruct<T>(_ value: inout T) {
    withUnsafeMutableBytes(of: &value) { buf in
        zeroize(buf)
    }
}

@inline(__always)
internal func cStructToBytes<T>(_ value: T) -> [UInt8] {
    withUnsafeBytes(of: value) { Array($0) }
}

@inline(__always)
internal func bytesToCStruct<T>(
    _ bytes: some ContiguousBytes,
    expectedLength: Int,
    into type: T.Type = T.self
) throws(Schnorr448Error) -> T {
    precondition(MemoryLayout<T>.size == expectedLength)
    var actualCount = 0
    var out: T?
    bytes.withUnsafeBytes { raw in
        actualCount = raw.count
        guard raw.count == expectedLength else { return }
        let ptr = UnsafeMutableRawPointer.allocate(
            byteCount: expectedLength,
            alignment: max(MemoryLayout<T>.alignment, 1)
        )
        ptr.initializeMemory(as: UInt8.self, repeating: 0, count: expectedLength)
        defer {
            zeroize(UnsafeMutableRawBufferPointer(start: ptr, count: expectedLength))
            ptr.deallocate()
        }
        if let base = raw.baseAddress {
            ptr.copyMemory(from: base, byteCount: expectedLength)
        }
        out = ptr.assumingMemoryBound(to: T.self).pointee
    }
    guard let result = out else {
        throw .invalidLength(expected: expectedLength, actual: actualCount)
    }
    return result
}

internal func decodeSchnorrHex(
    _ hex: String,
    expectedByteLength: Int,
    wipeOnError: Bool
) throws(Schnorr448Error) -> [UInt8] {
    do {
        return try decodeHex(hex, expectedByteLength: expectedByteLength, wipeOnError: wipeOnError)
    } catch {
        throw .invalidHex
    }
}

@inline(__always)
internal func isValidDecaf(_ check: () throws -> Void) -> Bool {
    do {
        try check()
        return true
    } catch {
        return false
    }
}

@inline(__always)
internal func withSecretKeyCStruct<E: Error, R>(
    _ secretKey: SecretKey,
    _ body: (UnsafePointer<decaf448_seckey_t>) throws(E) -> R
) throws(E) -> R {
    var raw = decaf448_seckey_t()
    defer { zeroizeCStruct(&raw) }
    secretKey.withUnsafeBytes { src in
        withUnsafeMutableBytes(of: &raw) { dst in
            if let s = src.baseAddress, let d = dst.baseAddress {
                d.copyMemory(from: s, byteCount: secretKeyLength)
            }
        }
    }
    return try withUnsafePointer(to: &raw) { ptr throws(E) in
        try body(ptr)
    }
}

@inline(__always)
internal func secretKeyFromCStruct(_ raw: decaf448_seckey_t) -> SecretKey {
    var copy = raw
    defer { zeroizeCStruct(&copy) }
    return Swift.withUnsafeBytes(of: &copy) { buf in
        try! SecretKey(bytes: buf)
    }
}

@inline(__always)
internal func publicKeyToCStruct(_ publicKey: PublicKey) -> decaf448_pubkey_t {
    var raw = decaf448_pubkey_t()
    publicKey.withUnsafeBytes { src in
        withUnsafeMutableBytes(of: &raw) { dst in
            if let s = src.baseAddress, let d = dst.baseAddress {
                d.copyMemory(from: s, byteCount: publicKeyLength)
            }
        }
    }
    return raw
}

@inline(__always)
internal func publicKeyFromCStruct(_ raw: decaf448_pubkey_t) -> PublicKey {
    var copy = raw
    return Swift.withUnsafeBytes(of: &copy) { buf in
        try! PublicKey(bytes: buf)
    }
}

@inline(__always)
internal func tweakToCStruct(_ tweak: Tweak) -> decaf448_tweak_t {
    var raw = decaf448_tweak_t()
    tweak.withUnsafeBytes { src in
        withUnsafeMutableBytes(of: &raw) { dst in
            if let s = src.baseAddress, let d = dst.baseAddress {
                d.copyMemory(from: s, byteCount: tweakLength)
            }
        }
    }
    return raw
}

@inline(__always)
internal func tweakFromCStruct(_ raw: decaf448_tweak_t) -> Tweak {
    var copy = raw
    defer { zeroizeCStruct(&copy) }
    return Swift.withUnsafeBytes(of: &copy) { buf in
        try! Tweak(bytes: buf)
    }
}
