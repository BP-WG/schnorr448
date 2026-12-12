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
    // packages that also link libdecaf448.a / libdecaf448_schnorr_bip32.a).
    const mod = b.addModule("decaf448_schnorr_bip32", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "decaf448", .module = decaf448_mod },
        },
    });

    // Static C library artifact (`libdecaf448_schnorr_bip32.a`) rooted at
    // `src/c_api.zig` with zero libc dependency, exporting ONLY Schnorr and
    // BIP-32 symbols so it links cleanly alongside `libdecaf448.a`.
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
        .name = "decaf448_schnorr_bip32",
        .root_module = c_api_mod,
    });
    lib.installHeader(
        b.path("include/decaf448_schnorr_bip32.h"),
        "decaf448_schnorr_bip32.h",
    );
    b.installArtifact(lib);

    // Pure-Zig unit and integration test suite (hash, schnorr, bip32, root).
    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    // Translate the freestanding C header (which includes "decaf448.h") for
    // C ABI parity and dual-library integration tests.
    const translate_c = b.addTranslateC(.{
        .root_source_file = b.path("include/decaf448_schnorr_bip32.h"),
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
    // headers (`decaf448.h` + `decaf448_schnorr_bip32.h`) and links BOTH
    // `libdecaf448.a` and `libdecaf448_schnorr_bip32.a` to prove zero duplicate
    // symbol collisions and full cross-library C ABI interoperability.
    const dual_lib_files = b.addWriteFiles();
    const dual_lib_src = dual_lib_files.add("dual_lib_c_abi_test.zig",
        \\const std = @import("std");
        \\const testing = std.testing;
        \\const c = @import("c_header");
        \\
        \\test "dual-library static link: libdecaf448.a + libdecaf448_schnorr_bip32.a end-to-end" {
        \\    const seed = "decaf448-dual-library-c-abi-seed-0123456789";
        \\    var master: c.decaf448_xprv_t = undefined;
        \\    defer c.decaf448_zeroize(&master, @sizeOf(c.decaf448_xprv_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_bip32_master_from_seed(&master, seed.ptr, seed.len),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_seckey_validate(&master.seckey),
        \\    );
        \\
        \\    var hardened: c.decaf448_xprv_t = undefined;
        \\    defer c.decaf448_zeroize(&hardened, @sizeOf(c.decaf448_xprv_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_bip32_derive_xprv(&hardened, &master, c.DECAF448_HARDENED_BIT | 44),
        \\    );
        \\
        \\    var parent_xpub: c.decaf448_xpub_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_bip32_xpub_from_xprv(&parent_xpub, &hardened),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_pubkey_validate(&parent_xpub.pubkey),
        \\    );
        \\
        \\    var child_xprv: c.decaf448_xprv_t = undefined;
        \\    defer c.decaf448_zeroize(&child_xprv, @sizeOf(c.decaf448_xprv_t));
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_bip32_derive_xprv(&child_xprv, &hardened, 7),
        \\    );
        \\
        \\    var child_xpub: c.decaf448_xpub_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_bip32_derive_xpub(&child_xpub, &parent_xpub, 7),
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
        \\    const digest: c.decaf448_digest_t = .{ .bytes = @splat(0x42) };
        \\    const aux: c.decaf448_aux_rand_t = .{ .bytes = @splat(0x24) };
        \\    var sig: c.decaf448_sig_t = undefined;
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_schnorr_sign(&sig, &child_xprv.seckey, &digest, &aux),
        \\    );
        \\    try testing.expectEqual(
        \\        @as(c_int, c.DECAF448_OK),
        \\        c.decaf448_schnorr_verify(&child_xpub.pubkey, &digest, &sig),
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

    const test_step = b.step("test", "Run Zig, C ABI, and dual-library unit tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_c_api_tests.step);
    test_step.dependOn(&run_dual_lib_tests.step);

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
        .name = "decaf448_schnorr_bip32",
        .root_module = embedded_mod,
    });
    const check_embedded_step = b.step(
        "check-embedded",
        "Cross-compile libdecaf448_schnorr_bip32.a for freestanding ARM Cortex-M4 (zero libc)",
    );
    check_embedded_step.dependOn(&embedded_lib.step);
}
