/**
 * Internal WebAssembly C ABI bindings for `include/schnorr448.h`, built atop
 * `decaf448/wasm`'s shared `createWasmRuntime` and `ScratchArena` engine.
 */

import {
  DECAF448_ELEMENT_LEN,
  DECAF448_ERR_INVALID_ELEMENT,
  DECAF448_ERR_INVALID_KEY,
  DECAF448_ERR_INVALID_SCALAR,
  DECAF448_ERR_INVALID_TWEAK,
  DECAF448_ERR_NOT_EQUAL,
  DECAF448_ERR_NULL_PTR,
  DECAF448_OK,
  DECAF448_PUBKEY_LEN,
  DECAF448_SCALAR_LEN,
  DECAF448_WIDE_SCALAR_LEN,
  LAYOUTS as DECAF_LAYOUTS,
  NULL_PTR,
  ScratchArena,
  createWasmRuntime,
  defLayout,
} from 'decaf448/wasm';

export {
  DECAF448_ELEMENT_LEN,
  DECAF448_ERR_INVALID_ELEMENT,
  DECAF448_ERR_INVALID_KEY,
  DECAF448_ERR_INVALID_SCALAR,
  DECAF448_ERR_INVALID_TWEAK,
  DECAF448_ERR_NOT_EQUAL,
  DECAF448_ERR_NULL_PTR,
  DECAF448_OK,
  DECAF448_PUBKEY_LEN,
  DECAF448_SCALAR_LEN,
  DECAF448_WIDE_SCALAR_LEN,
  NULL_PTR,
  ScratchArena,
  createWasmRuntime,
  defLayout,
};

// ============================================================================
// Protocol Constants & Status Codes (`include/schnorr448.h`)
// ============================================================================

export const SCHNORR448_SIG_LEN = 112;
export const SCHNORR448_DIGEST_LEN = 32;
export const SCHNORR448_AUX_RAND_LEN = 32;
export const SCHNORR448_CHAINCODE_LEN = 32;
export const SCHNORR448_HARDENED_BIT = 0x80000000;

export const SCHNORR448_MUSIG2_SESSION_RAND_LEN = 32;
export const SCHNORR448_MUSIG2_SECNONCE_LEN = 168;
export const SCHNORR448_MUSIG2_PUBNONCE_LEN = 112;
export const SCHNORR448_MUSIG2_AGGNONCE_LEN = 112;
export const SCHNORR448_MUSIG2_PSIG_LEN = 56;
export const SCHNORR448_MUSIG2_KEYAGG_CTX_LEN = 200;
export const SCHNORR448_MUSIG2_SESSION_LEN = 368;

export const SCHNORR448_OK = DECAF448_OK;
export const SCHNORR448_ERR_NULL_PTR = DECAF448_ERR_NULL_PTR;
export const SCHNORR448_ERR_INVALID_KEY = DECAF448_ERR_INVALID_KEY;
export const SCHNORR448_ERR_INVALID_TWEAK = DECAF448_ERR_INVALID_TWEAK;
export const SCHNORR448_ERR_INVALID_SIG = -100;
export const SCHNORR448_ERR_VERIFY_FAILED = -101;
export const SCHNORR448_ERR_INVALID_SEED = -102;
export const SCHNORR448_ERR_HARDENED_PUB = -103;
export const SCHNORR448_ERR_DERIVATION = -104;
export const SCHNORR448_ERR_INVALID_SIGNER_COUNT = -105;
export const SCHNORR448_ERR_INVALID_NONCE = -106;
export const SCHNORR448_ERR_INVALID_CONTEXT = -107;
export const SCHNORR448_ERR_INVALID_PARTIAL_SIG = -108;
export const SCHNORR448_ERR_INVALID_EXTRA_IN = -109;

// ============================================================================
// C ABI Fixed-Length Struct Layouts (`decaf448.h` + `schnorr448.h`)
// ============================================================================

export const LAYOUTS = Object.freeze({
  ...DECAF_LAYOUTS,

  schnorr448_sig_t: defLayout('schnorr448_sig_t', SCHNORR448_SIG_LEN, {
    bytes: { offset: 0, size: SCHNORR448_SIG_LEN },
  }),
  schnorr448_digest_t: defLayout('schnorr448_digest_t', SCHNORR448_DIGEST_LEN, {
    bytes: { offset: 0, size: SCHNORR448_DIGEST_LEN },
  }),
  schnorr448_aux_rand_t: defLayout('schnorr448_aux_rand_t', SCHNORR448_AUX_RAND_LEN, {
    bytes: { offset: 0, size: SCHNORR448_AUX_RAND_LEN },
  }),
  schnorr448_chaincode_t: defLayout('schnorr448_chaincode_t', SCHNORR448_CHAINCODE_LEN, {
    bytes: { offset: 0, size: SCHNORR448_CHAINCODE_LEN },
  }),

  schnorr448_xprv_t: defLayout('schnorr448_xprv_t', 88, {
    seckey: { offset: 0, size: DECAF448_SCALAR_LEN },
    chain_code: { offset: 56, size: SCHNORR448_CHAINCODE_LEN },
  }),
  schnorr448_xpub_t: defLayout('schnorr448_xpub_t', 88, {
    pubkey: { offset: 0, size: DECAF448_PUBKEY_LEN },
    chain_code: { offset: 56, size: SCHNORR448_CHAINCODE_LEN },
  }),

  schnorr448_musig2_session_rand_t: defLayout(
    'schnorr448_musig2_session_rand_t',
    SCHNORR448_MUSIG2_SESSION_RAND_LEN,
    { bytes: { offset: 0, size: SCHNORR448_MUSIG2_SESSION_RAND_LEN } },
  ),
  schnorr448_musig2_pubnonce_t: defLayout(
    'schnorr448_musig2_pubnonce_t',
    SCHNORR448_MUSIG2_PUBNONCE_LEN,
    { bytes: { offset: 0, size: SCHNORR448_MUSIG2_PUBNONCE_LEN } },
  ),
  schnorr448_musig2_aggnonce_t: defLayout(
    'schnorr448_musig2_aggnonce_t',
    SCHNORR448_MUSIG2_AGGNONCE_LEN,
    { bytes: { offset: 0, size: SCHNORR448_MUSIG2_AGGNONCE_LEN } },
  ),
  schnorr448_musig2_psig_t: defLayout('schnorr448_musig2_psig_t', SCHNORR448_MUSIG2_PSIG_LEN, {
    bytes: { offset: 0, size: SCHNORR448_MUSIG2_PSIG_LEN },
  }),

  schnorr448_musig2_secnonce_t: defLayout(
    'schnorr448_musig2_secnonce_t',
    SCHNORR448_MUSIG2_SECNONCE_LEN,
    {
      k1: { offset: 0, size: DECAF448_SCALAR_LEN },
      k2: { offset: 56, size: DECAF448_SCALAR_LEN },
      pk: { offset: 112, size: DECAF448_PUBKEY_LEN },
    },
  ),
  schnorr448_musig2_keyagg_ctx_t: defLayout(
    'schnorr448_musig2_keyagg_ctx_t',
    SCHNORR448_MUSIG2_KEYAGG_CTX_LEN,
    {
      agg_pubkey: { offset: 0, size: DECAF448_PUBKEY_LEN },
      tweak_acc: { offset: 56, size: DECAF448_SCALAR_LEN },
      keyagg_list_hash: { offset: 112, size: 32 },
      second_key: { offset: 144, size: DECAF448_PUBKEY_LEN },
    },
  ),
  schnorr448_musig2_session_t: defLayout(
    'schnorr448_musig2_session_t',
    SCHNORR448_MUSIG2_SESSION_LEN,
    {
      keyagg_ctx: { offset: 0, size: SCHNORR448_MUSIG2_KEYAGG_CTX_LEN },
      nonce_coeff: { offset: 200, size: DECAF448_SCALAR_LEN },
      final_nonce: { offset: 256, size: DECAF448_PUBKEY_LEN },
      challenge: { offset: 312, size: DECAF448_SCALAR_LEN },
    },
  ),
});

export const REQUIRED_EXPORTS = Object.freeze([
  'schnorr448_sign',
  'schnorr448_verify',
  'schnorr448_bip32_master_from_seed',
  'schnorr448_bip32_xpub_from_xprv',
  'schnorr448_bip32_derive_xprv',
  'schnorr448_bip32_derive_xpub',
  'schnorr448_bip32_derive_xpub_tweak',
  'schnorr448_musig2_key_sort',
  'schnorr448_musig2_key_agg',
  'schnorr448_musig2_apply_tweak',
  'schnorr448_musig2_nonce_gen',
  'schnorr448_musig2_counter_nonce_gen',
  'schnorr448_musig2_nonce_agg',
  'schnorr448_musig2_session_init',
  'schnorr448_musig2_partial_sign',
  'schnorr448_musig2_partial_verify',
  'schnorr448_musig2_partial_sig_agg',
  'schnorr448_musig2_deterministic_sign',
]);

const defaultRuntime = createWasmRuntime({
  name: 'schnorr448',
  requiredExports: REQUIRED_EXPORTS,
  zeroizeSymbol: 'decaf448_zeroize',
  scratchPages: 4,
});

export const initSync = defaultRuntime.initSync;
export const isInitialized = defaultRuntime.isInitialized;
export const ensureInitialized = defaultRuntime.ensureInitialized;
export const withScratch = defaultRuntime.withScratch;
export const raw = defaultRuntime.raw;

export function writeNullableBytes(arena, bytes) {
  if (bytes === null || bytes === undefined) {
    return NULL_PTR;
  }
  return arena.writeBytes(bytes);
}

// Automatic synchronous initialization on Node.js, Deno, and Bun.
const isServerJsRuntime =
  typeof process !== 'undefined' &&
  process.versions != null &&
  typeof process.versions.node === 'string';

if (isServerJsRuntime && !isInitialized()) {
  const fs = await import('node:fs');
  const path = await import('node:path');
  const distUrl = new URL('../wasm/schnorr448.wasm', import.meta.url);
  const explicitPath = process.env.SCHNORR448_WASM_PATH;
  const libDir = process.env.SCHNORR448_LIB_DIR;
  const libDirCandidate = libDir ? path.join(libDir, 'schnorr448.wasm') : null;

  if (explicitPath) {
    if (!fs.existsSync(explicitPath)) {
      throw new Error(`SCHNORR448_WASM_PATH does not exist: ${explicitPath}`);
    }
    initSync(fs.readFileSync(explicitPath));
  } else if (libDirCandidate && fs.existsSync(libDirCandidate)) {
    initSync(fs.readFileSync(libDirCandidate));
  } else if (fs.existsSync(distUrl)) {
    initSync(fs.readFileSync(distUrl));
  } else {
    const { ensureWasmBuilt } = await import('../scripts/build-wasm.js');
    const wasmPath = ensureWasmBuilt({ distOut: false });
    initSync(fs.readFileSync(wasmPath));
  }
}
