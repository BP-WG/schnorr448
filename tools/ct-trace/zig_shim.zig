//! Thin C-callable wrapper compiled at each target `OptimizeMode` (`Debug`,
//! `ReleaseSafe`, `ReleaseFast`, `ReleaseSmall`) as a standalone object file
//! so `zig build ct-check` traces the exact machine code emitted for pure-Zig
//! `schnorr448` (`src/root.zig`) types and entry points alongside `src/c_api.zig`.

const schnorr448 = @import("schnorr448");

pub export fn ct_zig_keypair_tweak(
    out_sk: *[56]u8,
    out_pk: *[56]u8,
    sk: *const [56]u8,
    tweak: *const [56]u8,
) callconv(.c) c_int {
    var kp = schnorr448.KeyPair.fromSecretKey(sk.*) catch return -1;
    defer kp.zeroize();
    kp.validate() catch return -2;

    var tweaked = kp.tweakAdd(tweak.*) catch return -3;
    defer tweaked.zeroize();

    out_sk.* = tweaked.secret_key;
    out_pk.* = tweaked.public_key;
    return 0;
}

pub export fn ct_zig_bip32_zeroize(
    out_pk: *[56]u8,
    out_tweak: *[56]u8,
    seed_ptr: [*]const u8,
    seed_len: usize,
    normal_idx: u32,
) callconv(.c) c_int {
    var master = schnorr448.masterFromSeed(seed_ptr[0..seed_len]) catch return -1;
    defer master.zeroize();

    const master_pub = schnorr448.toExtendedPublic(master) catch return -2;
    var child_pub = schnorr448.deriveChildPublicWithTweak(master_pub, normal_idx) catch return -3;
    defer child_pub.zeroize();

    out_pk.* = child_pub.xpub.pubkey;
    out_tweak.* = child_pub.tweak;
    return 0;
}

pub export fn ct_zig_order_and_sort_pubkeys(
    out_lo: *[56]u8,
    out_hi: *[56]u8,
    pubkeys_ptr: [*][56]u8,
    count: usize,
) callconv(.c) c_int {
    const ordered = schnorr448.orderPublicKeys(pubkeys_ptr[0], pubkeys_ptr[1]);
    out_lo.* = ordered.lo;
    out_hi.* = ordered.hi;
    schnorr448.sortPubkeys(pubkeys_ptr[0..count]) catch return -1;
    return 0;
}
