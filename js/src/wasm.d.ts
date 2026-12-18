import type {
  FieldDescriptor,
  ScratchArena,
  StructLayout,
  WasmRuntime,
  WasmRuntimeOptions,
} from 'decaf448/wasm';

export type { FieldDescriptor, ScratchArena, StructLayout, WasmRuntime, WasmRuntimeOptions };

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
  createWasmRuntime,
  defLayout,
} from 'decaf448/wasm';

export declare const SCHNORR448_SIG_LEN: 112;
export declare const SCHNORR448_DIGEST_LEN: 32;
export declare const SCHNORR448_AUX_RAND_LEN: 32;
export declare const SCHNORR448_CHAINCODE_LEN: 32;
export declare const SCHNORR448_HARDENED_BIT: 0x80000000;

export declare const SCHNORR448_MUSIG2_SESSION_RAND_LEN: 32;
export declare const SCHNORR448_MUSIG2_SECNONCE_LEN: 168;
export declare const SCHNORR448_MUSIG2_PUBNONCE_LEN: 112;
export declare const SCHNORR448_MUSIG2_AGGNONCE_LEN: 112;
export declare const SCHNORR448_MUSIG2_PSIG_LEN: 56;
export declare const SCHNORR448_MUSIG2_KEYAGG_CTX_LEN: 200;
export declare const SCHNORR448_MUSIG2_SESSION_LEN: 368;

export declare const SCHNORR448_OK: 0;
export declare const SCHNORR448_ERR_NULL_PTR: -1;
export declare const SCHNORR448_ERR_INVALID_KEY: -4;
export declare const SCHNORR448_ERR_INVALID_TWEAK: -5;
export declare const SCHNORR448_ERR_INVALID_SIG: -100;
export declare const SCHNORR448_ERR_VERIFY_FAILED: -101;
export declare const SCHNORR448_ERR_INVALID_SEED: -102;
export declare const SCHNORR448_ERR_HARDENED_PUB: -103;
export declare const SCHNORR448_ERR_DERIVATION: -104;
export declare const SCHNORR448_ERR_INVALID_SIGNER_COUNT: -105;
export declare const SCHNORR448_ERR_INVALID_NONCE: -106;
export declare const SCHNORR448_ERR_INVALID_CONTEXT: -107;
export declare const SCHNORR448_ERR_INVALID_PARTIAL_SIG: -108;
export declare const SCHNORR448_ERR_INVALID_EXTRA_IN: -109;

export declare const LAYOUTS: Readonly<{
  decaf448_scalar_t: StructLayout;
  decaf448_wide_scalar_t: StructLayout;
  decaf448_element_t: StructLayout;
  decaf448_seckey_t: StructLayout;
  decaf448_pubkey_t: StructLayout;
  decaf448_tweak_t: StructLayout;
  schnorr448_sig_t: StructLayout;
  schnorr448_digest_t: StructLayout;
  schnorr448_aux_rand_t: StructLayout;
  schnorr448_chaincode_t: StructLayout;
  schnorr448_xprv_t: StructLayout;
  schnorr448_xpub_t: StructLayout;
  schnorr448_musig2_session_rand_t: StructLayout;
  schnorr448_musig2_pubnonce_t: StructLayout;
  schnorr448_musig2_aggnonce_t: StructLayout;
  schnorr448_musig2_psig_t: StructLayout;
  schnorr448_musig2_secnonce_t: StructLayout;
  schnorr448_musig2_keyagg_ctx_t: StructLayout;
  schnorr448_musig2_session_t: StructLayout;
}>;

export declare const REQUIRED_EXPORTS: readonly string[];

export declare function initSync(
  wasmSource: BufferSource | WebAssembly.Module,
): WebAssembly.Exports;
export declare function isInitialized(): boolean;
export declare function ensureInitialized(): WebAssembly.Exports;
export declare function withScratch<T>(
  fn: (arena: ScratchArena, exports: Record<string, any>) => T,
): T;
export declare const raw: Record<string, any>;
export declare function writeNullableBytes(
  arena: ScratchArena,
  bytes: Uint8Array | null | undefined,
): number;
