# Constant-Time Trace Check (`zig build ct-check`)

Source-level constant-time code is necessary but not sufficient: whether an optimizing compiler keeps masked selections, oblivious sorting networks, SHA-256/HMAC rounds, and table scans branch-free depends on the target architecture, CPU tuning, and optimize mode.

`zig build ct-check` links `libschnorr448`, `libdecaf448`, and the pure-Zig `schnorr448` shim (`tools/ct-trace/zig_shim.zig`) into bare-metal images and executes every C API and pure-Zig operation under QEMU across **18 target/CPU/optimize configurations** (ARM Cortex-M4, AArch64 `generic`/`apple_m1`/`neoverse_n1`, x86-64 `x86_64`/`x86_64_v3`, and RISC-V `baseline_rv64` across `ReleaseFast`, `ReleaseSafe`, `ReleaseSmall`, and `Debug`) while a QEMU TCG plugin records:

- the address of every executed instruction, and
- the virtual address, direction, and size of every memory access.

A configuration passes only if (`300` traced calls per configuration):
1. every emulated call reproduces the native reference output byte-for-byte,
2. for every operation — all 18 C API functions (`schnorr448_sign`, `schnorr448_verify`, all 5 `schnorr448_bip32_*` functions, and all 11 `schnorr448_musig2_*` functions) plus the pure-Zig entry points (`KeyPair.fromSecretKey` + `KeyPair.tweakAdd`, `ExtendedSecretKey.zeroize` + `DerivedPublicChild.zeroize`, `orderPublicKeys` + `sortPubkeys`) — all 12 test vectors produce **one single instruction trace and one single memory-access trace**, and
3. both deliberately leaky positive controls (`control_leaky_branch` and `control_leaky_lookup`) are flagged.

```sh
zig build ct-check -j4
# Diagnose a trace divergence between trace indices <a> and <b>:
zig build ct-check -Dct-diff=0,1
```

Platform startup files, linker scripts, and the QEMU TCG plugin (`cttrace.c`) are shared directly from `deps/decaf448.zig/tools/ct-trace/`.

## Scope & Public Parameters

- Establishes identical control flow and identical memory-access patterns for the traced inputs under QEMU emulation across all 18 `ct_matrix` configurations; it does not measure operand-dependent CPU instruction latency on physical silicon.
- Public API parameters (`seed_len`, `pubkey_count`, `tweak_count`, `extra_in_len`, option presence `NULL` vs. non-`NULL`, BIP-32 hardened vs. non-hardened bit `index >= 0x80000000`, and validation error returns) are public by contract. Within any fixed public configuration — including signing as `second_key` vs. any other participant in `partial_sign` and `deterministic_sign`, sorting duplicate/reverse/sorted key arrays in `key_sort` / `sortPubkeys`, and hitting the `R1 + b * R2 == I` generator fallback in `session_init` — execution traces are identical.
