const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const decaf448_dep = b.dependency("decaf448", .{
        .target = target,
        .optimize = optimize,
    });
    const decaf448_mod = decaf448_dep.module("decaf448");
    const decaf448_lib = decaf448_dep.artifact("decaf448");

    // Public pure-Zig module (no exported C symbols, safe for downstream Zig
    // packages that also link libdecaf448.a / libschnorr448.a).
    const mod = b.addModule("schnorr448", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf448_mod },
        },
    });

    // Static C library artifact (`libschnorr448.a`) rooted at
    // `src/c_api.zig` with zero libc dependency, exporting ONLY Schnorr,
    // BIP-32, and MuSig2 symbols so it links cleanly alongside `libdecaf448.a`.
    const c_api_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf448_mod },
        },
    });

    const lib = b.addLibrary(.{
        .linkage = .static,
        .name = "schnorr448",
        .root_module = c_api_mod,
    });
    lib.installHeader(
        b.path("include/schnorr448.h"),
        "schnorr448.h",
    );
    b.installArtifact(lib);

    // Pure-Zig unit and integration test suite (hash, schnorr, bip32, musig2, root).
    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    // Translate the freestanding C header (which includes "decaf448.h") for
    // C ABI parity and dual-library integration tests.
    const translate_c = b.addTranslateC(.{
        .root_source_file = b.path("include/schnorr448.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    translate_c.addIncludePath(decaf448_dep.path("include"));
    const c_header_mod = translate_c.createModule();

    // C API unit & header-parity test suite (imports `c_header` and links
    // `libdecaf448.a` alongside `src/c_api.zig`).
    const c_api_test_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf448_mod },
            .{ .name = "c_header", .module = c_header_mod },
        },
    });
    c_api_test_mod.linkLibrary(decaf448_lib);
    const c_api_tests = b.addTest(.{
        .root_module = c_api_test_mod,
    });
    const run_c_api_tests = b.addRunArtifact(c_api_tests);

    // Dual-library static-archive link test: consumes ONLY the translated C
    // headers (`decaf448.h` + `schnorr448.h`) and links BOTH
    // `libdecaf448.a` and `libschnorr448.a` to prove zero duplicate
    // symbol collisions and full cross-library C ABI interoperability.
    const dual_lib_files = b.addWriteFiles();
    const dual_lib_src = dual_lib_files.add("dual_lib_c_abi_test.zig",
        \\const std = @import("std");
        \\const testing = std.testing;
        \\const c = @import("c_header");
        \\
        \\test "dual-library static link: libdecaf448.a + libschnorr448.a end-to-end" {
        \\    const seed = "decaf448-dual-library-c-abi-seed-0123456789";
        \\    var master: c.schnorr448_xprv_t = undefined;
        \\    defer c.decaf448_zeroize(&master, @sizeOf(c.schnorr448_xprv_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_bip32_master_from_seed(&master, seed.ptr, seed.len),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_seckey_validate(&master.seckey),
        \\    );
        \\
        \\    var hardened: c.schnorr448_xprv_t = undefined;
        \\    defer c.decaf448_zeroize(&hardened, @sizeOf(c.schnorr448_xprv_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_bip32_derive_xprv(&hardened, &master, c.SCHNORR448_HARDENED_BIT | 44),
        \\    );
        \\
        \\    var parent_xpub: c.schnorr448_xpub_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_bip32_xpub_from_xprv(&parent_xpub, &hardened),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_pubkey_validate(&parent_xpub.pubkey),
        \\    );
        \\
        \\    var child_xprv: c.schnorr448_xprv_t = undefined;
        \\    defer c.decaf448_zeroize(&child_xprv, @sizeOf(c.schnorr448_xprv_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_bip32_derive_xprv(&child_xprv, &hardened, 7),
        \\    );
        \\
        \\    var child_xpub: c.schnorr448_xpub_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_bip32_derive_xpub(&child_xpub, &parent_xpub, 7),
        \\    );
        \\
        \\    // Cross-check pubkey derivation via core libdecaf448.a symbol.
        \\    var direct_pk: c.decaf448_pubkey_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_pubkey_from_seckey(&direct_pk, &child_xprv.seckey),
        \\    );
        \\    try testing.expectEqualSlices(u8, &direct_pk.bytes, &child_xpub.pubkey.bytes);
        \\    try testing.expectEqualSlices(u8, &child_xprv.chain_code.bytes, &child_xpub.chain_code.bytes);
        \\
        \\    // Sign with derived child secret key and verify with publicly derived xpub.
        \\    const digest: c.schnorr448_digest_t = .{ .bytes = @splat(0x42) };
        \\    const aux: c.schnorr448_aux_rand_t = .{ .bytes = @splat(0x24) };
        \\    var sig: c.schnorr448_sig_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_sign(&sig, &child_xprv.seckey, &digest, &aux),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_verify(&child_xpub.pubkey, &digest, &sig),
        \\    );
        \\}
        \\
        \\test "dual-library static link: BIP-32 tweak + MuSig2 + schnorr448_verify end-to-end" {
        \\    // Derive 3 independent signer keys via BIP-32.
        \\    const seeds = [3][]const u8{
        \\        "dual-lib-musig2-signer-0-seed-0001",
        \\        "dual-lib-musig2-signer-1-seed-0002",
        \\        "dual-lib-musig2-signer-2-seed-0003",
        \\    };
        \\    var sks: [3]c.decaf448_seckey_t = undefined;
        \\    defer c.decaf448_zeroize(&sks, @sizeOf(@TypeOf(sks)));
        \\    var pks: [3]c.decaf448_pubkey_t = undefined;
        \\    for (0..3) |i| {
        \\        var xprv: c.schnorr448_xprv_t = undefined;
        \\        defer c.decaf448_zeroize(&xprv, @sizeOf(c.schnorr448_xprv_t));
        \\        try testing.expectEqual(
        \\            @as(c_int, c.SCHNORR448_OK),
        \\            c.schnorr448_bip32_master_from_seed(&xprv, seeds[i].ptr, seeds[i].len),
        \\        );
        \\        sks[i] = xprv.seckey;
        \\        try testing.expectEqual(
        \\            @as(c_int, c.DECAF448_OK),
        \\            c.decaf448_pubkey_from_seckey(&pks[i], &sks[i]),
        \\        );
        \\    }
        \\
        \\    // Sort public keys canonically while tracking corresponding secret keys.
        \\    var sorted_pks = pks;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_key_sort(&sorted_pks, 3),
        \\    );
        \\    var sorted_sks: [3]c.decaf448_seckey_t = undefined;
        \\    defer c.decaf448_zeroize(&sorted_sks, @sizeOf(@TypeOf(sorted_sks)));
        \\    for (0..3) |i| {
        \\        for (0..3) |j| {
        \\            if (std.mem.eql(u8, &sorted_pks[i].bytes, &pks[j].bytes)) {
        \\                sorted_sks[i] = sks[j];
        \\                break;
        \\            }
        \\        }
        \\    }
        \\
        \\    // Aggregate keys and apply a 2-level non-hardened BIP-32 watch-only tweak chain (/ 0 / 5).
        \\    var ctx: c.schnorr448_musig2_keyagg_ctx_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_key_agg(&ctx, &sorted_pks, 3),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_pubkey_validate(&ctx.agg_pubkey),
        \\    );
        \\
        \\    var agg_xpub: c.schnorr448_xpub_t = .{
        \\        .pubkey = ctx.agg_pubkey,
        \\        .chain_code = .{ .bytes = @splat(0x55) },
        \\    };
        \\    var path_tweaks: [2]c.decaf448_tweak_t = undefined;
        \\    for ([_]u32{ 0, 5 }, 0..) |idx, level| {
        \\        var tw: c.decaf448_tweak_t = undefined;
        \\        var tweaked_direct: c.decaf448_pubkey_t = undefined;
        \\        const prev_pk = agg_xpub.pubkey;
        \\        try testing.expectEqual(
        \\            @as(c_int, c.SCHNORR448_OK),
        \\            c.schnorr448_bip32_derive_xpub_tweak(&agg_xpub, &tw, &agg_xpub, idx),
        \\        );
        \\        // Cross-check tweak homomorphism with core libdecaf448.a symbol.
        \\        try testing.expectEqual(
        \\            @as(c_int, c.DECAF448_OK),
        \\            c.decaf448_pubkey_tweak_add(&tweaked_direct, &prev_pk, &tw),
        \\        );
        \\        try testing.expectEqualSlices(u8, &tweaked_direct.bytes, &agg_xpub.pubkey.bytes);
        \\
        \\        path_tweaks[level] = tw;
        \\        try testing.expectEqual(
        \\            @as(c_int, c.SCHNORR448_OK),
        \\            c.schnorr448_musig2_apply_tweak(&ctx, &ctx, &tw),
        \\        );
        \\        try testing.expectEqualSlices(u8, &agg_xpub.pubkey.bytes, &ctx.agg_pubkey.bytes);
        \\    }
        \\
        \\    // Cooperative 3-of-3 signing: nonce_gen + counter_nonce_gen + deterministic_sign.
        \\    const digest: c.schnorr448_digest_t = .{ .bytes = @splat(0x7A) };
        \\    const rand0: c.schnorr448_musig2_session_rand_t = .{ .bytes = @splat(0x11) };
        \\    const aux2: c.schnorr448_aux_rand_t = .{ .bytes = @splat(0x33) };
        \\
        \\    var sn0: c.schnorr448_musig2_secnonce_t = undefined;
        \\    var pn0: c.schnorr448_musig2_pubnonce_t = undefined;
        \\    defer c.decaf448_zeroize(&sn0, @sizeOf(c.schnorr448_musig2_secnonce_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_nonce_gen(&sn0, &pn0, &rand0, &sorted_sks[0], &sorted_pks[0], &ctx.agg_pubkey, &digest, "dual", 4),
        \\    );
        \\
        \\    var sn1: c.schnorr448_musig2_secnonce_t = undefined;
        \\    var pn1: c.schnorr448_musig2_pubnonce_t = undefined;
        \\    defer c.decaf448_zeroize(&sn1, @sizeOf(c.schnorr448_musig2_secnonce_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_counter_nonce_gen(&sn1, &pn1, 9, &sorted_sks[1], &sorted_pks[1], &ctx.agg_pubkey, &digest, null, 0),
        \\    );
        \\
        \\    const other_pns = [_]c.schnorr448_musig2_pubnonce_t{ pn0, pn1 };
        \\    var agg_other: c.schnorr448_musig2_aggnonce_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_nonce_agg(&agg_other, &other_pns, 2),
        \\    );
        \\
        \\    var pn2: c.schnorr448_musig2_pubnonce_t = undefined;
        \\    var psig2: c.schnorr448_musig2_psig_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_deterministic_sign(&pn2, &psig2, &sorted_sks[2], &agg_other, &sorted_pks, 3, &path_tweaks, 2, &digest, &aux2),
        \\    );
        \\
        \\    const all_pns = [_]c.schnorr448_musig2_pubnonce_t{ pn0, pn1, pn2 };
        \\    var aggnonce: c.schnorr448_musig2_aggnonce_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_nonce_agg(&aggnonce, &all_pns, 3),
        \\    );
        \\
        \\    var session: c.schnorr448_musig2_session_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_session_init(&session, &ctx, &aggnonce, &digest),
        \\    );
        \\
        \\    var psig0: c.schnorr448_musig2_psig_t = undefined;
        \\    var psig1: c.schnorr448_musig2_psig_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_partial_sign(&psig0, &sn0, &sorted_sks[0], &session),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_partial_sign(&psig1, &sn1, &sorted_sks[1], &session),
        \\    );
        \\
        \\    // Verify all 3 partial signatures and aggregate into a standard 112-byte Schnorr signature.
        \\    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_verify(&psig0, &pn0, &sorted_pks[0], &session));
        \\    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_verify(&psig1, &pn1, &sorted_pks[1], &session));
        \\    try testing.expectEqual(@as(c_int, c.SCHNORR448_OK), c.schnorr448_musig2_partial_verify(&psig2, &pn2, &sorted_pks[2], &session));
        \\
        \\    const psigs = [_]c.schnorr448_musig2_psig_t{ psig0, psig1, psig2 };
        \\    var agg_sig: c.schnorr448_sig_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_musig2_partial_sig_agg(&agg_sig, &psigs, 3, &session),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.SCHNORR448_OK),
        \\        c.schnorr448_verify(&agg_xpub.pubkey, &digest, &agg_sig),
        \\    );
        \\}
        \\
    );
    const dual_lib_mod = b.createModule(.{
        .root_source_file = dual_lib_src,
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "c_header", .module = c_header_mod },
        },
    });
    dual_lib_mod.linkLibrary(decaf448_lib);
    dual_lib_mod.linkLibrary(lib);
    const dual_lib_tests = b.addTest(.{
        .root_module = dual_lib_mod,
    });
    const run_dual_lib_tests = b.addRunArtifact(dual_lib_tests);

    // The dependency's own test step includes its internal arithmetic, RFC
    // vectors and C ABI. Importing its module alone does not run those tests.
    const decaf_tests = decaf448_dep.builder.top_level_steps.get("test").?;
    const conformance_mod = b.createModule(.{
        .root_source_file = b.path("tests/conformance.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "schnorr448", .module = mod },
            .{ .name = "c_header", .module = c_header_mod },
        },
    });
    conformance_mod.linkLibrary(decaf448_lib);
    conformance_mod.linkLibrary(lib);
    const conformance_tests = b.addTest(.{ .root_module = conformance_mod });
    const run_conformance = b.addRunArtifact(conformance_tests);

    // The field is private to decaf448. Import it only into an isolated
    // test binary, without exposing coordinates in either library's API.
    const field_mod = b.createModule(.{
        .root_source_file = decaf448_dep.path("src/field.zig"),
    });
    const field_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/field.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "field", .module = field_mod }},
        }),
    });
    const conformance_step = b.step("test-conformance", "Run the independent protocol vectors and decaf448 tests");
    conformance_step.dependOn(&run_conformance.step);
    conformance_step.dependOn(&b.addRunArtifact(field_tests).step);
    conformance_step.dependOn(&decaf_tests.step);

    const test_step = b.step("test", "Run the protocol, C ABI, conformance and decaf448 suites");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_c_api_tests.step);
    test_step.dependOn(&run_dual_lib_tests.step);
    test_step.dependOn(conformance_step);

    // Native benchmark executable (`zig build bench -Doptimize=ReleaseFast`).
    const bench_step = b.step("bench", "Run native Schnorr448, BIP-32, and MuSig2* benchmarks");
    const bench_mod = b.createModule(.{
        .root_source_file = b.path("bench/bench.zig"),
        .target = target,
        .optimize = optimize,
    });
    bench_mod.addImport("schnorr448", mod);
    const bench_exe = b.addExecutable(.{
        .name = "schnorr448-bench",
        .root_module = bench_mod,
    });
    const run_bench = b.addRunArtifact(bench_exe);
    bench_step.dependOn(&run_bench.step);

    // Freestanding 32-bit embedded cross-compilation verification (ARM Cortex-M4).
    const embedded_target = b.resolveTargetQuery(.{
        .cpu_arch = .thumb,
        .os_tag = .freestanding,
        .abi = .none,
        .cpu_model = .{ .explicit = &std.Target.arm.cpu.cortex_m4 },
    });
    const embedded_decaf448_dep = b.dependency("decaf448", .{
        .target = embedded_target,
        .optimize = optimize,
    });
    const embedded_mod = b.createModule(.{
        .root_source_file = b.path("src/c_api.zig"),
        .target = embedded_target,
        .optimize = optimize,
        .link_libc = false,
        .imports = &.{
            .{ .name = "decaf448", .module = embedded_decaf448_dep.module("decaf448") },
        },
    });
    const embedded_lib = b.addLibrary(.{
        .linkage = .static,
        .name = "schnorr448",
        .root_module = embedded_mod,
    });
    const check_embedded_step = b.step(
        "check-embedded",
        "Cross-compile libschnorr448.a for freestanding ARM Cortex-M4 (zero libc)",
    );
    check_embedded_step.dependOn(&embedded_lib.step);

    // Constant-time trace check under QEMU (`zig build ct-check`).
    addCtCheckStep(b, decaf448_dep);
}

// ============================================================================
// Constant-Time Trace Check (`zig build ct-check`)
// ============================================================================
//
// Executes every C API function bare-metal under QEMU with varied secrets and
// edge-case inputs and requires identical instruction-address and memory-access
// traces across Cortex-M4, AArch64, x86-64, and RISC-V (see `tools/ct-trace/README.md`).

const ct_dir = "tools/ct-trace";

const ct_plugin_include_dirs = [_][]const u8{
    "/opt/homebrew/include",
    "/opt/homebrew/include/glib-2.0",
    "/opt/homebrew/lib/glib-2.0/include",
    "/usr/local/include",
    "/usr/local/include/glib-2.0",
    "/usr/local/lib/glib-2.0/include",
    "/usr/include/glib-2.0",
    "/usr/lib/x86_64-linux-gnu/glib-2.0/include",
    "/usr/lib/aarch64-linux-gnu/glib-2.0/include",
    "/usr/lib64/glib-2.0/include",
    "/usr/lib/glib-2.0/include",
};

const CtPlatform = struct {
    triple: []const u8,
    plat_c: []const u8,
    start_asm: ?[]const u8 = null,
    linker_script: []const u8,
    entry: []const u8,
    flat_image: bool = false,
    code_model: std.builtin.CodeModel = .default,
    qemu: []const u8,
    qemu_args: []const []const u8,
};

const ct_cortex_m: CtPlatform = .{
    .triple = "thumb-freestanding-eabi",
    .plat_c = "plat_cortex_m.c",
    .linker_script = "cortex_m.ld",
    .entry = "reset_handler",
    .qemu = "qemu-system-arm",
    .qemu_args = &.{
        "-M",                  "mps2-an386",
        "-cpu",                "cortex-m4",
        "-serial",             "none",
        "-semihosting-config", "enable=on,target=native",
    },
};

const ct_aarch64: CtPlatform = .{
    .triple = "aarch64-freestanding",
    .plat_c = "plat_aarch64.c",
    .start_asm = "start_aarch64.S",
    .linker_script = "aarch64.ld",
    .entry = "_start",
    .qemu = "qemu-system-aarch64",
    .qemu_args = &.{
        "-M",                  "virt",
        "-cpu",                "max",
        "-m",                  "256M",
        "-serial",             "none",
        "-semihosting-config", "enable=on,target=native",
    },
};

const ct_x86_64: CtPlatform = .{
    .triple = "x86_64-freestanding",
    .plat_c = "plat_x86_64.c",
    .start_asm = "start_x86_64.S",
    .linker_script = "x86_64.ld",
    .entry = "_start32",
    .flat_image = true,
    .qemu = "qemu-system-x86_64",
    .qemu_args = &.{
        "-cpu",       "max",
        "-m",         "256M",
        "-serial",    "none",
        "-no-reboot", "-debugcon",
        "stdio",
    },
};

const ct_riscv64: CtPlatform = .{
    .triple = "riscv64-freestanding",
    .plat_c = "plat_riscv64.c",
    .start_asm = "start_riscv64.S",
    .linker_script = "riscv64.ld",
    .code_model = .medium,
    .entry = "_start",
    .qemu = "qemu-system-riscv64",
    .qemu_args = &.{
        "-M",      "virt",
        "-m",      "256M",
        "-bios",   "none",
        "-serial", "stdio",
    },
};

const CtConfig = struct {
    platform: *const CtPlatform,
    cpu: []const u8,
    optimize: std.builtin.OptimizeMode,
};

const ct_matrix = [_]CtConfig{
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .ReleaseFast },
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .ReleaseSafe },
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .ReleaseSmall },
    .{ .platform = &ct_cortex_m, .cpu = "cortex_m4", .optimize = .Debug },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .ReleaseFast },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .ReleaseSafe },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .ReleaseSmall },
    .{ .platform = &ct_aarch64, .cpu = "generic", .optimize = .Debug },
    .{ .platform = &ct_aarch64, .cpu = "apple_m1", .optimize = .ReleaseFast },
    .{ .platform = &ct_aarch64, .cpu = "neoverse_n1", .optimize = .ReleaseFast },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .ReleaseFast },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .ReleaseSafe },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .ReleaseSmall },
    .{ .platform = &ct_x86_64, .cpu = "x86_64", .optimize = .Debug },
    .{ .platform = &ct_x86_64, .cpu = "x86_64_v3", .optimize = .ReleaseFast },
    .{ .platform = &ct_riscv64, .cpu = "baseline_rv64", .optimize = .ReleaseFast },
    .{ .platform = &ct_riscv64, .cpu = "baseline_rv64", .optimize = .ReleaseSmall },
    .{ .platform = &ct_riscv64, .cpu = "baseline_rv64", .optimize = .Debug },
};

fn ctModeName(optimize: std.builtin.OptimizeMode) []const u8 {
    return switch (optimize) {
        .Debug => "Debug",
        .ReleaseSafe => "ReleaseSafe",
        .ReleaseFast => "ReleaseFast",
        .ReleaseSmall => "ReleaseSmall",
    };
}

fn ctTarget(b: *std.Build, triple: []const u8, cpu: []const u8) std.Build.ResolvedTarget {
    const query = std.Target.Query.parse(.{ .arch_os_abi = triple, .cpu_features = cpu }) catch
        @panic("invalid ct-check target");
    return b.resolveTargetQuery(query);
}

const CtObjects = struct {
    decaf: *std.Build.Step.Compile,
    schnorr: *std.Build.Step.Compile,
    zig_shim: *std.Build.Step.Compile,
};

fn ctZigLibraries(
    b: *std.Build,
    decaf448_dep: *std.Build.Dependency,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    code_model: std.builtin.CodeModel,
) CtObjects {
    const decaf_mod = b.createModule(.{
        .root_source_file = decaf448_dep.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .code_model = code_model,
    });
    const schnorr_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
        .code_model = code_model,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf_mod },
        },
    });
    const decaf_obj = b.addObject(.{
        .name = "decaf448",
        .root_module = b.createModule(.{
            .root_source_file = decaf448_dep.path("src/c_api.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
            .code_model = code_model,
        }),
    });
    const schnorr_obj = b.addObject(.{
        .name = "schnorr448",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/c_api.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
            .code_model = code_model,
            .imports = &.{
                .{ .name = "decaf448", .module = decaf_mod },
            },
        }),
    });
    const zig_shim_obj = b.addObject(.{
        .name = "schnorr448-zig-shim",
        .root_module = b.createModule(.{
            .root_source_file = b.path(ct_dir ++ "/zig_shim.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = false,
            .code_model = code_model,
            .imports = &.{
                .{ .name = "schnorr448", .module = schnorr_mod },
            },
        }),
    });
    return .{ .decaf = decaf_obj, .schnorr = schnorr_obj, .zig_shim = zig_shim_obj };
}

const CtContext = struct {
    step: *std.Build.Step,
    report: *std.Build.Step.Run,
    plugin: *std.Build.Step.Compile,
    diff: ?[]const u8,
};

fn addCtRun(
    b: *std.Build,
    decaf448_dep: *std.Build.Dependency,
    ctx: CtContext,
    platform: *const CtPlatform,
    target: std.Build.ResolvedTarget,
    name: []const u8,
    objs: CtObjects,
) void {
    const mod = b.createModule(.{
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = false,
        .code_model = platform.code_model,
    });
    mod.addCSourceFile(.{
        .file = b.path(ct_dir ++ "/harness.c"),
        .flags = &.{"-ffreestanding"},
    });
    mod.addCSourceFile(.{
        .file = decaf448_dep.path(b.fmt("tools/ct-trace/{s}", .{platform.plat_c})),
        .flags = &.{"-ffreestanding"},
    });
    if (platform.start_asm) |start_asm| {
        mod.addAssemblyFile(decaf448_dep.path(b.fmt("tools/ct-trace/{s}", .{start_asm})));
    }
    mod.addIncludePath(b.path("include"));
    mod.addIncludePath(decaf448_dep.path("include"));
    mod.addIncludePath(decaf448_dep.path("tools/ct-trace"));
    mod.addObject(objs.decaf);
    mod.addObject(objs.schnorr);
    mod.addObject(objs.zig_shim);

    const harness = b.addExecutable(.{ .name = "ct-harness", .root_module = mod });
    harness.setLinkerScript(decaf448_dep.path(b.fmt("tools/ct-trace/{s}", .{platform.linker_script})));
    harness.entry = .{ .symbol_name = platform.entry };
    const image = if (platform.flat_image)
        harness.addObjCopy(.{ .format = .binary }).getOutput()
    else
        harness.getEmittedBin();

    const qemu = b.addSystemCommand(&.{ platform.qemu, "-display", "none", "-monitor", "none" });
    qemu.addArgs(platform.qemu_args);
    qemu.addArg("-kernel");
    qemu.addFileArg(image);
    qemu.addArg("-plugin");
    qemu.addFileArg(ctx.plugin.getEmittedBin());
    if (ctx.diff) |indices| {
        qemu.setEnvironmentVariable("CTTRACE_DIFF", indices);
        const install = b.addInstallFile(harness.getEmittedBin(), b.fmt("ct-trace/{s}.elf", .{name}));
        ctx.step.dependOn(&install.step);
    }

    ctx.report.addArg(name);
    ctx.report.addFileArg(qemu.captureStdOut(.{}));
    ctx.report.addFileArg(qemu.captureStdErr(.{}));
}

fn addCtCheckStep(b: *std.Build, decaf448_dep: *std.Build.Dependency) void {
    const step = b.step(
        "ct-check",
        "Trace-check constant-time execution under QEMU (see tools/ct-trace/README.md)",
    );
    const extra_include_dirs = b.option(
        []const []const u8,
        "ct-include",
        "ct-check: extra include directory for qemu-plugin.h / glib.h (may be repeated)",
    ) orelse &.{};
    const diff = b.option(
        []const u8,
        "ct-diff",
        "ct-check: report where two traces first diverge, e.g. -Dct-diff=0,1",
    );
    const host = b.graph.host;

    const plugin_mod = b.createModule(.{ .target = host, .optimize = .ReleaseFast, .link_libc = true });
    plugin_mod.addCSourceFile(.{ .file = decaf448_dep.path("tools/ct-trace/cttrace.c"), .flags = &.{} });
    plugin_mod.addIncludePath(decaf448_dep.path("tools/ct-trace"));
    for (extra_include_dirs) |dir| plugin_mod.addIncludePath(.{ .cwd_relative = dir });
    for (ct_plugin_include_dirs) |dir| plugin_mod.addSystemIncludePath(.{ .cwd_relative = dir });
    const plugin = b.addLibrary(.{ .linkage = .dynamic, .name = "cttrace", .root_module = plugin_mod });
    plugin.linker_allow_shlib_undefined = true;

    const analyze = b.addExecutable(.{
        .name = "ct-analyze",
        .root_module = b.createModule(.{
            .root_source_file = b.path(ct_dir ++ "/analyze.zig"),
            .target = host,
            .optimize = .ReleaseSafe,
        }),
    });
    const report = b.addRunArtifact(analyze);
    report.has_side_effects = true;
    step.dependOn(&report.step);
    const ctx: CtContext = .{ .step = step, .report = report, .plugin = plugin, .diff = diff };

    const reference_mod = b.createModule(.{ .target = host, .optimize = .ReleaseFast, .link_libc = true });
    reference_mod.addCSourceFile(.{ .file = b.path(ct_dir ++ "/harness.c"), .flags = &.{"-DCT_HOST"} });
    reference_mod.addCSourceFile(.{
        .file = decaf448_dep.path("tools/ct-trace/plat_host.c"),
        .flags = &.{"-DCT_HOST"},
    });
    reference_mod.addIncludePath(b.path("include"));
    reference_mod.addIncludePath(decaf448_dep.path("include"));
    reference_mod.addIncludePath(decaf448_dep.path("tools/ct-trace"));
    const host_objs = ctZigLibraries(b, decaf448_dep, host, .ReleaseFast, .default);
    reference_mod.addObject(host_objs.decaf);
    reference_mod.addObject(host_objs.schnorr);
    reference_mod.addObject(host_objs.zig_shim);
    const reference = b.addRunArtifact(b.addExecutable(.{ .name = "ct-reference", .root_module = reference_mod }));
    report.addFileArg(reference.captureStdOut(.{}));

    for (ct_matrix) |config| {
        const target = ctTarget(b, config.platform.triple, config.cpu);
        const name = b.fmt("zig-{s}-{s}-{s}", .{
            @tagName(target.result.cpu.arch), config.cpu, ctModeName(config.optimize),
        });
        const objs = ctZigLibraries(b, decaf448_dep, target, config.optimize, config.platform.code_model);
        addCtRun(b, decaf448_dep, ctx, config.platform, target, name, objs);
    }
}
