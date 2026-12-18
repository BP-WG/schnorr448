import 'dart:typed_data';

import 'package:decaf448/decaf448.dart';

import 'error.dart';

/// Compatibility alias matching `Signature.toHexUpper()` / `ExtendedPublicKey.toHexUpper()`.
extension Schnorr448PublicKeyHexExt on PublicKey {
  /// Encodes this public key as uppercase hexadecimal.
  String toHexUpper() => toUpperHex();
}

Uint8List requireExactLength(Uint8List bytes, int expected) {
  if (bytes.length != expected) {
    throw Schnorr448InvalidLengthException(
      expected: expected,
      actual: bytes.length,
    );
  }
  return bytes;
}

Uint8List decodeSchnorrHex(
  String hex,
  int expectedBytes, {
  required bool wipeOnError,
}) {
  try {
    return decodeHex(
      hex,
      expectedByteLen: expectedBytes,
      wipeOnError: wipeOnError,
    );
  } on InvalidHexException {
    throw const Schnorr448InvalidHexException();
  }
}

bool isValidDecaf(void Function() validateFn) {
  try {
    validateFn();
    return true;
  } on Decaf448Exception {
    return false;
  }
}
