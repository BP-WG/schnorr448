//! Native microbenchmark suite for `schnorr448.zig` (`zig build bench -Doptimize=ReleaseFast`).
//!
//! Measures median and mean latency (`ns/op` / `us/op` / `ms/op`) and throughput (`ops/s`)
//! across single-signer Schnorr signatures (`sign` / `verify`), BIP-32 hierarchical key
//! derivation, and MuSig2* multi-signature operations (individual stages and full 2-of-2
//! and 3-of-3 signing round-trips) over RFC 9496 Decaf448.
//! Inputs and outputs pass through `std.mem.doNotOptimizeAway` so LLVM cannot hoist or
//! dead-code-eliminate timed work.

const std = @import("std");
const builtin = @import("builtin");
const schnorr448 = @import("schnorr448");
const decaf448 = schnorr448.decaf448;

const TRIALS: usize = 7;

fn fillPattern(comptime len: usize, mul: u8, bias: u8) [len]u8 {
    var out: [len]u8 = undefined;
    for (0..len) |i| {
        out[i] = @as(u8, @truncate(i)) *% mul +% bias;
    }
    return out;
}

const Stats = struct {
    median_ns: f64,
    mean_ns: f64,
};

fn recordStats(samples_ns: *[TRIALS]u64, iters: usize) Stats {
    std.mem.sort(u64, samples_ns, {}, comptime std.sort.asc(u64));
    var total: u128 = 0;
    for (samples_ns.*) |s| total += s;
    const denom = @as(f64, @floatFromInt(iters));
    return .{
        .median_ns = @as(f64, @floatFromInt(samples_ns[TRIALS / 2])) / denom,
        .mean_ns = (@as(f64, @floatFromInt(total)) / @as(f64, @floatFromInt(TRIALS))) / denom,
    };
}

fn printRow(stdout: *std.Io.Writer, name: []const u8, iters: usize, stats: Stats) !void {
    const ops_per_sec = 1_000_000_000.0 / stats.median_ns;
    if (stats.median_ns >= 1000.0) {
        try stdout.print(
            "| {s:<38} | {d:>8} | {d:>9.2} us | {d:>9.2} us | {d:>11.1} ops/s |\n",
            .{ name, iters, stats.median_ns / 1_000.0, stats.mean_ns / 1_000.0, ops_per_sec },
        );
    } else {
        try stdout.print(
            "| {s:<38} | {d:>8} | {d:>9.1} ns | {d:>9.1} ns | {d:>11.1} ops/s |\n",
            .{ name, iters, stats.median_ns, stats.mean_ns, ops_per_sec },
        );
    }
}

fn elapsedNs(io: std.Io, start: std.Io.Timestamp) u64 {
    const dur = start.untilNow(io, .awake);
    return @intCast(@max(0, dur.nanoseconds));
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var stdout_buf: [8192]u8 = undefined;
    var stdout_file = std.Io.File.stdout().writer(io, &stdout_buf);
    const stdout = &stdout_file.interface;

    try stdout.print(
        \\schnorr448.zig Native Benchmark Suite ({s}-{s}, optimize={s}, {d} trials)
        \\+----------------------------------------+----------+--------------+--------------+-------------------+
        \\| Operation                              |   Iters  |    Median    |     Mean     |     Throughput    |
        \\+----------------------------------------+----------+--------------+--------------+-------------------+
        \\
    , .{
        @tagName(builtin.cpu.arch),
        @tagName(builtin.os.tag),
        @tagName(builtin.mode),
        TRIALS,
    });
    if (builtin.mode == .debug) {
        try stdout.print("| NOTE: Debug build active; run `zig build bench -Doptimize=ReleaseFast` for release timings.         |\n", .{});
        try stdout.print("+----------------------------------------+----------+--------------+--------------+-------------------+\n", .{});
    }

    const scale: usize = if (builtin.mode == .debug) 20 else 1;

    var seed0 = fillPattern(32, 19, 3);
    var seed1 = fillPattern(32, 37, 11);
    var seed2 = fillPattern(32, 59, 23);
    defer {
        decaf448.zeroize(&seed0);
        decaf448.zeroize(&seed1);
        decaf448.zeroize(&seed2);
    }

    var master0 = try schnorr448.masterFromSeed(&seed0);
    var master1 = try schnorr448.masterFromSeed(&seed1);
    var master2 = try schnorr448.masterFromSeed(&seed2);
    defer {
        master0.zeroize();
        master1.zeroize();
        master2.zeroize();
    }

    const xpub0 = try schnorr448.toExtendedPublic(master0);
    const xpub1 = try schnorr448.toExtendedPublic(master1);
    const xpub2 = try schnorr448.toExtendedPublic(master2);

    var sks3 = [3]schnorr448.SecretKey{ master0.seckey, master1.seckey, master2.seckey };
    defer for (&sks3) |*sk| decaf448.zeroize(sk);
    var pks3 = [3]schnorr448.PublicKey{ xpub0.pubkey, xpub1.pubkey, xpub2.pubkey };
    try schnorr448.sortPubkeys(&pks3);

    // Match sorted_sks to sorted pks3.
    var sorted_sks3: [3]schnorr448.SecretKey = undefined;
    defer for (&sorted_sks3) |*sk| decaf448.zeroize(sk);
    const orig_pks3 = [3]schnorr448.PublicKey{ xpub0.pubkey, xpub1.pubkey, xpub2.pubkey };
    for (pks3, 0..) |spk, i| {
        for (orig_pks3, 0..) |opk, j| {
            if (std.mem.eql(u8, &spk, &opk)) {
                sorted_sks3[i] = sks3[j];
                break;
            }
        }
    }

    var pks2 = [2]schnorr448.PublicKey{ pks3[0], pks3[1] };
    var sks2 = [2]schnorr448.SecretKey{ sorted_sks3[0], sorted_sks3[1] };
    defer for (&sks2) |*sk| decaf448.zeroize(sk);

    var digest: schnorr448.Digest = fillPattern(32, 71, 5);
    var aux_rand: schnorr448.AuxRand = fillPattern(32, 43, 17);
    var rand0: schnorr448.SessionRand = fillPattern(32, 29, 7);
    var rand1: schnorr448.SessionRand = fillPattern(32, 53, 13);
    var rand2: schnorr448.SessionRand = fillPattern(32, 83, 29);
    defer {
        decaf448.zeroize(&aux_rand);
        decaf448.zeroize(&rand0);
        decaf448.zeroize(&rand1);
        decaf448.zeroize(&rand2);
    }

    var derived_tw = try schnorr448.deriveChildPublicWithTweak(xpub0, 7);
    var tweak = derived_tw.tweak;
    derived_tw.zeroize();
    defer decaf448.zeroize(&tweak);

    var samples: [TRIALS]u64 = undefined;

    // ------------------------------------------------------------------------
    // 1. KeyPair & Single-Signer Schnorr Signatures
    // ------------------------------------------------------------------------
    var sk0 = sks2[0];
    var pk0 = pks2[0];
    const valid_sig = try schnorr448.sign(sk0, digest, aux_rand);
    try schnorr448.verify(pk0, digest, valid_sig);

    {
        const iters = @max(5, 500 / scale);
        for (0..10) |_| {
            var kp = try schnorr448.KeyPair.fromSecretKey(sk0);
            std.mem.doNotOptimizeAway(&kp);
            kp.zeroize();
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sk0);
                var kp = schnorr448.KeyPair.fromSecretKey(sk0) catch unreachable;
                std.mem.doNotOptimizeAway(&kp);
                kp.zeroize();
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "KeyPair.fromSecretKey", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(5, 500 / scale);
        var kp_base = try schnorr448.KeyPair.fromSecretKey(sk0);
        defer kp_base.zeroize();
        for (0..10) |_| {
            var kp_tw = try kp_base.tweakAdd(tweak);
            std.mem.doNotOptimizeAway(&kp_tw);
            kp_tw.zeroize();
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&kp_base);
                std.mem.doNotOptimizeAway(&tweak);
                var kp_tw = kp_base.tweakAdd(tweak) catch unreachable;
                std.mem.doNotOptimizeAway(&kp_tw);
                kp_tw.zeroize();
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "KeyPair.tweakAdd", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(5, 250 / scale);
        for (0..10) |_| {
            const s = try schnorr448.sign(sk0, digest, null);
            std.mem.doNotOptimizeAway(&s);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sk0);
                std.mem.doNotOptimizeAway(&digest);
                const s = schnorr448.sign(sk0, digest, null) catch unreachable;
                std.mem.doNotOptimizeAway(&s);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "schnorr.sign (deterministic)", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(5, 250 / scale);
        for (0..10) |_| {
            const s = try schnorr448.sign(sk0, digest, aux_rand);
            std.mem.doNotOptimizeAway(&s);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sk0);
                std.mem.doNotOptimizeAway(&digest);
                std.mem.doNotOptimizeAway(&aux_rand);
                const s = schnorr448.sign(sk0, digest, aux_rand) catch unreachable;
                std.mem.doNotOptimizeAway(&s);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "schnorr.sign (hedged)", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(5, 250 / scale);
        var sig_in = valid_sig;
        for (0..10) |_| {
            try schnorr448.verify(pk0, digest, sig_in);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&pk0);
                std.mem.doNotOptimizeAway(&digest);
                std.mem.doNotOptimizeAway(&sig_in);
                schnorr448.verify(pk0, digest, sig_in) catch unreachable;
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "schnorr.verify", iters, recordStats(&samples, iters));
    }

    // ------------------------------------------------------------------------
    // 2. BIP-32 Hierarchical Key Derivation
    // ------------------------------------------------------------------------
    {
        const iters = @max(20, 20_000 / scale);
        for (0..100) |_| {
            var m = try schnorr448.masterFromSeed(&seed0);
            std.mem.doNotOptimizeAway(&m);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&seed0);
                var m = schnorr448.masterFromSeed(&seed0) catch unreachable;
                std.mem.doNotOptimizeAway(&m);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "bip32.masterFromSeed (32B)", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(20, 20_000 / scale);
        var parent = master0;
        for (0..100) |_| {
            var c = try schnorr448.deriveChildSecret(parent, schnorr448.HARDENED_BIT | 44);
            std.mem.doNotOptimizeAway(&c);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&parent);
                var c = schnorr448.deriveChildSecret(parent, schnorr448.HARDENED_BIT | 44) catch unreachable;
                std.mem.doNotOptimizeAway(&c);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "bip32.deriveChildSecret (hardened)", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(5, 250 / scale);
        var parent = master0;
        for (0..10) |_| {
            var c = try schnorr448.deriveChildSecret(parent, 7);
            std.mem.doNotOptimizeAway(&c);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&parent);
                var c = schnorr448.deriveChildSecret(parent, 7) catch unreachable;
                std.mem.doNotOptimizeAway(&c);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "bip32.deriveChildSecret (normal)", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(5, 250 / scale);
        var parent_pub = xpub0;
        for (0..10) |_| {
            var c = try schnorr448.deriveChildPublicWithTweak(parent_pub, 7);
            std.mem.doNotOptimizeAway(&c);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&parent_pub);
                var c = schnorr448.deriveChildPublicWithTweak(parent_pub, 7) catch unreachable;
                std.mem.doNotOptimizeAway(&c);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "bip32.deriveChildPublicWithTweak", iters, recordStats(&samples, iters));
    }

    // ------------------------------------------------------------------------
    // 3. MuSig2* Multi-Signatures (Individual Stages & Full Round-Trips)
    // ------------------------------------------------------------------------
    {
        const iters = @max(50, 50_000 / scale);
        var unsorted8: [8]schnorr448.PublicKey = .{
            xpub2.pubkey, xpub0.pubkey, xpub1.pubkey, derived_tw.xpub.pubkey,
            xpub1.pubkey, xpub2.pubkey, xpub0.pubkey, pks3[1],
        };
        for (0..100) |_| {
            var tmp = unsorted8;
            try schnorr448.sortPubkeys(&tmp);
            std.mem.doNotOptimizeAway(&tmp);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&unsorted8);
                var tmp = unsorted8;
                schnorr448.sortPubkeys(&tmp) catch unreachable;
                std.mem.doNotOptimizeAway(&tmp);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.sortPubkeys (8 keys, CT)", iters, recordStats(&samples, iters));
    }

    var ctx2 = try schnorr448.keyAgg(&pks2);
    const ctx3 = try schnorr448.keyAgg(&pks3);

    {
        const iters = @max(5, 250 / scale);
        for (0..10) |_| {
            const c = try schnorr448.keyAgg(&pks2);
            std.mem.doNotOptimizeAway(&c);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&pks2);
                const c = schnorr448.keyAgg(&pks2) catch unreachable;
                std.mem.doNotOptimizeAway(&c);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.keyAgg (2-of-2)", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(5, 200 / scale);
        for (0..10) |_| {
            const c = try schnorr448.keyAgg(&pks3);
            std.mem.doNotOptimizeAway(&c);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&pks3);
                const c = schnorr448.keyAgg(&pks3) catch unreachable;
                std.mem.doNotOptimizeAway(&c);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.keyAgg (3-of-3)", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(5, 250 / scale);
        for (0..10) |_| {
            const c = try schnorr448.applyTweak(ctx2, tweak);
            std.mem.doNotOptimizeAway(&c);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&ctx2);
                std.mem.doNotOptimizeAway(&tweak);
                const c = schnorr448.applyTweak(ctx2, tweak) catch unreachable;
                std.mem.doNotOptimizeAway(&c);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.applyTweak", iters, recordStats(&samples, iters));
    }

    var np0 = try schnorr448.nonceGen(rand0, pks3[0], .{
        .sk = sorted_sks3[0],
        .aggpk = ctx2.agg_pubkey,
        .digest = digest,
    });
    defer np0.secnonce.zeroize();
    var np1 = try schnorr448.nonceGen(rand1, pks3[1], .{
        .sk = sorted_sks3[1],
        .aggpk = ctx2.agg_pubkey,
        .digest = digest,
    });
    defer np1.secnonce.zeroize();
    var np2 = try schnorr448.nonceGen(rand2, pks3[2], .{
        .sk = sorted_sks3[2],
        .aggpk = ctx3.agg_pubkey,
        .digest = digest,
    });
    defer np2.secnonce.zeroize();

    {
        const iters = @max(5, 250 / scale);
        for (0..10) |_| {
            var np = try schnorr448.nonceGen(rand0, pk0, .{
                .sk = sk0,
                .aggpk = ctx2.agg_pubkey,
                .digest = digest,
            });
            std.mem.doNotOptimizeAway(&np);
            np.secnonce.zeroize();
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&rand0);
                std.mem.doNotOptimizeAway(&pk0);
                std.mem.doNotOptimizeAway(&sk0);
                var np = schnorr448.nonceGen(rand0, pk0, .{
                    .sk = sk0,
                    .aggpk = ctx2.agg_pubkey,
                    .digest = digest,
                }) catch unreachable;
                std.mem.doNotOptimizeAway(&np);
                np.secnonce.zeroize();
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.nonceGen (hedged)", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(5, 250 / scale);
        var ctr: u64 = 42;
        for (0..10) |_| {
            var np = try schnorr448.counterNonceGen(ctr, sk0, pk0, ctx2.agg_pubkey, digest, null);
            std.mem.doNotOptimizeAway(&np);
            np.secnonce.zeroize();
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&ctr);
                std.mem.doNotOptimizeAway(&sk0);
                std.mem.doNotOptimizeAway(&pk0);
                var np = schnorr448.counterNonceGen(ctr, sk0, pk0, ctx2.agg_pubkey, digest, null) catch unreachable;
                std.mem.doNotOptimizeAway(&np);
                np.secnonce.zeroize();
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.counterNonceGen", iters, recordStats(&samples, iters));
    }

    var pns2 = [2]schnorr448.PubNonce{ np0.pubnonce, np1.pubnonce };
    var pns3 = [3]schnorr448.PubNonce{ np0.pubnonce, np1.pubnonce, np2.pubnonce };
    var aggnonce2 = try schnorr448.nonceAgg(&pns2);

    {
        const iters = @max(10, 500 / scale);
        for (0..20) |_| {
            const an = try schnorr448.nonceAgg(&pns2);
            std.mem.doNotOptimizeAway(&an);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&pns2);
                const an = schnorr448.nonceAgg(&pns2) catch unreachable;
                std.mem.doNotOptimizeAway(&an);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.nonceAgg (2-of-2)", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(10, 500 / scale);
        for (0..20) |_| {
            const an = try schnorr448.nonceAgg(&pns3);
            std.mem.doNotOptimizeAway(&an);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&pns3);
                const an = schnorr448.nonceAgg(&pns3) catch unreachable;
                std.mem.doNotOptimizeAway(&an);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.nonceAgg (3-of-3)", iters, recordStats(&samples, iters));
    }

    var session2 = try schnorr448.sessionInit(ctx2, aggnonce2, digest);

    {
        const iters = @max(5, 250 / scale);
        for (0..10) |_| {
            const ses = try schnorr448.sessionInit(ctx2, aggnonce2, digest);
            std.mem.doNotOptimizeAway(&ses);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&ctx2);
                std.mem.doNotOptimizeAway(&aggnonce2);
                std.mem.doNotOptimizeAway(&digest);
                const ses = schnorr448.sessionInit(ctx2, aggnonce2, digest) catch unreachable;
                std.mem.doNotOptimizeAway(&ses);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.sessionInit", iters, recordStats(&samples, iters));
    }

    var sn0_copy = np0.secnonce;
    var sn1_copy = np1.secnonce;
    const psig0 = try schnorr448.partialSign(&sn0_copy, sks2[0], session2);
    const psig1 = try schnorr448.partialSign(&sn1_copy, sks2[1], session2);
    try schnorr448.partialVerify(psig0, np0.pubnonce, pks2[0], session2);
    try schnorr448.partialVerify(psig1, np1.pubnonce, pks2[1], session2);
    const agg_sig2 = try schnorr448.partialSigAgg(&.{ psig0, psig1 }, session2);
    try schnorr448.verify(ctx2.agg_pubkey, digest, agg_sig2);

    {
        const iters = @max(5, 150 / scale);
        for (0..5) |_| {
            var sn = np0.secnonce;
            const ps = try schnorr448.partialSign(&sn, sk0, session2);
            std.mem.doNotOptimizeAway(&ps);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                var sn = np0.secnonce;
                std.mem.doNotOptimizeAway(&sn);
                std.mem.doNotOptimizeAway(&sk0);
                std.mem.doNotOptimizeAway(&session2);
                const ps = schnorr448.partialSign(&sn, sk0, session2) catch unreachable;
                std.mem.doNotOptimizeAway(&ps);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.partialSign", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(5, 150 / scale);
        var ps_in = psig0;
        var pn_in = np0.pubnonce;
        for (0..5) |_| {
            try schnorr448.partialVerify(ps_in, pn_in, pk0, session2);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&ps_in);
                std.mem.doNotOptimizeAway(&pn_in);
                std.mem.doNotOptimizeAway(&pk0);
                std.mem.doNotOptimizeAway(&session2);
                schnorr448.partialVerify(ps_in, pn_in, pk0, session2) catch unreachable;
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.partialVerify", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(10, 2_000 / scale);
        var psigs = [2]schnorr448.PartialSignature{ psig0, psig1 };
        for (0..100) |_| {
            const sig = try schnorr448.partialSigAgg(&psigs, session2);
            std.mem.doNotOptimizeAway(&sig);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&psigs);
                std.mem.doNotOptimizeAway(&session2);
                const sig = schnorr448.partialSigAgg(&psigs, session2) catch unreachable;
                std.mem.doNotOptimizeAway(&sig);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.partialSigAgg (2-of-2)", iters, recordStats(&samples, iters));
    }

    {
        const iters = @max(5, 100 / scale);
        var agg_other = try schnorr448.nonceAgg(&.{np0.pubnonce});
        var sk1 = sks2[1];
        for (0..5) |_| {
            const res = try schnorr448.deterministicSign(sk1, agg_other, &pks2, &.{}, digest, aux_rand);
            std.mem.doNotOptimizeAway(&res);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sk1);
                std.mem.doNotOptimizeAway(&agg_other);
                std.mem.doNotOptimizeAway(&pks2);
                std.mem.doNotOptimizeAway(&digest);
                std.mem.doNotOptimizeAway(&aux_rand);
                const res = schnorr448.deterministicSign(sk1, agg_other, &pks2, &.{}, digest, aux_rand) catch unreachable;
                std.mem.doNotOptimizeAway(&res);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2.deterministicSign (2-of-2)", iters, recordStats(&samples, iters));
    }

    // Full 2-of-2 MuSig2* round-trip (cached KeyAggContext: 2x nonceGen + nonceAgg + sessionInit + 2x partialSign + partialSigAgg)
    {
        const iters = @max(3, 60 / scale);
        for (0..3) |_| {
            var n0 = try schnorr448.nonceGen(rand0, pks2[0], .{ .sk = sks2[0], .aggpk = ctx2.agg_pubkey, .digest = digest });
            var n1 = try schnorr448.nonceGen(rand1, pks2[1], .{ .sk = sks2[1], .aggpk = ctx2.agg_pubkey, .digest = digest });
            const an = try schnorr448.nonceAgg(&.{ n0.pubnonce, n1.pubnonce });
            const ses = try schnorr448.sessionInit(ctx2, an, digest);
            const ps0 = try schnorr448.partialSign(&n0.secnonce, sks2[0], ses);
            const ps1 = try schnorr448.partialSign(&n1.secnonce, sks2[1], ses);
            const sig = try schnorr448.partialSigAgg(&.{ ps0, ps1 }, ses);
            try schnorr448.verify(ctx2.agg_pubkey, digest, sig);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&ctx2);
                std.mem.doNotOptimizeAway(&sks2);
                std.mem.doNotOptimizeAway(&pks2);
                std.mem.doNotOptimizeAway(&digest);
                var n0 = schnorr448.nonceGen(rand0, pks2[0], .{ .sk = sks2[0], .aggpk = ctx2.agg_pubkey, .digest = digest }) catch unreachable;
                var n1 = schnorr448.nonceGen(rand1, pks2[1], .{ .sk = sks2[1], .aggpk = ctx2.agg_pubkey, .digest = digest }) catch unreachable;
                const an = schnorr448.nonceAgg(&.{ n0.pubnonce, n1.pubnonce }) catch unreachable;
                const ses = schnorr448.sessionInit(ctx2, an, digest) catch unreachable;
                const ps0 = schnorr448.partialSign(&n0.secnonce, sks2[0], ses) catch unreachable;
                const ps1 = schnorr448.partialSign(&n1.secnonce, sks2[1], ses) catch unreachable;
                const sig = schnorr448.partialSigAgg(&.{ ps0, ps1 }, ses) catch unreachable;
                std.mem.doNotOptimizeAway(&sig);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2 2-of-2 round-trip (cached ctx)", iters, recordStats(&samples, iters));
    }

    // Full 2-of-2 MuSig2* round-trip (including keyAgg)
    {
        const iters = @max(3, 60 / scale);
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sks2);
                std.mem.doNotOptimizeAway(&pks2);
                std.mem.doNotOptimizeAway(&digest);
                const c = schnorr448.keyAgg(&pks2) catch unreachable;
                var n0 = schnorr448.nonceGen(rand0, pks2[0], .{ .sk = sks2[0], .aggpk = c.agg_pubkey, .digest = digest }) catch unreachable;
                var n1 = schnorr448.nonceGen(rand1, pks2[1], .{ .sk = sks2[1], .aggpk = c.agg_pubkey, .digest = digest }) catch unreachable;
                const an = schnorr448.nonceAgg(&.{ n0.pubnonce, n1.pubnonce }) catch unreachable;
                const ses = schnorr448.sessionInit(c, an, digest) catch unreachable;
                const ps0 = schnorr448.partialSign(&n0.secnonce, sks2[0], ses) catch unreachable;
                const ps1 = schnorr448.partialSign(&n1.secnonce, sks2[1], ses) catch unreachable;
                const sig = schnorr448.partialSigAgg(&.{ ps0, ps1 }, ses) catch unreachable;
                std.mem.doNotOptimizeAway(&sig);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2 2-of-2 round-trip (full)", iters, recordStats(&samples, iters));
    }

    // Full 3-of-3 MuSig2* round-trip (including keyAgg)
    {
        const iters = @max(3, 40 / scale);
        for (0..2) |_| {
            const c = try schnorr448.keyAgg(&pks3);
            var n0 = try schnorr448.nonceGen(rand0, pks3[0], .{ .sk = sorted_sks3[0], .aggpk = c.agg_pubkey, .digest = digest });
            var n1 = try schnorr448.nonceGen(rand1, pks3[1], .{ .sk = sorted_sks3[1], .aggpk = c.agg_pubkey, .digest = digest });
            var n2 = try schnorr448.nonceGen(rand2, pks3[2], .{ .sk = sorted_sks3[2], .aggpk = c.agg_pubkey, .digest = digest });
            const an = try schnorr448.nonceAgg(&.{ n0.pubnonce, n1.pubnonce, n2.pubnonce });
            const ses = try schnorr448.sessionInit(c, an, digest);
            const ps0 = try schnorr448.partialSign(&n0.secnonce, sorted_sks3[0], ses);
            const ps1 = try schnorr448.partialSign(&n1.secnonce, sorted_sks3[1], ses);
            const ps2 = try schnorr448.partialSign(&n2.secnonce, sorted_sks3[2], ses);
            const sig = try schnorr448.partialSigAgg(&.{ ps0, ps1, ps2 }, ses);
            try schnorr448.verify(c.agg_pubkey, digest, sig);
        }
        for (&samples) |*slot| {
            const t0 = std.Io.Timestamp.now(io, .awake);
            for (0..iters) |_| {
                std.mem.doNotOptimizeAway(&sorted_sks3);
                std.mem.doNotOptimizeAway(&pks3);
                std.mem.doNotOptimizeAway(&digest);
                const c = schnorr448.keyAgg(&pks3) catch unreachable;
                var n0 = schnorr448.nonceGen(rand0, pks3[0], .{ .sk = sorted_sks3[0], .aggpk = c.agg_pubkey, .digest = digest }) catch unreachable;
                var n1 = schnorr448.nonceGen(rand1, pks3[1], .{ .sk = sorted_sks3[1], .aggpk = c.agg_pubkey, .digest = digest }) catch unreachable;
                var n2 = schnorr448.nonceGen(rand2, pks3[2], .{ .sk = sorted_sks3[2], .aggpk = c.agg_pubkey, .digest = digest }) catch unreachable;
                const an = schnorr448.nonceAgg(&.{ n0.pubnonce, n1.pubnonce, n2.pubnonce }) catch unreachable;
                const ses = schnorr448.sessionInit(c, an, digest) catch unreachable;
                const ps0 = schnorr448.partialSign(&n0.secnonce, sorted_sks3[0], ses) catch unreachable;
                const ps1 = schnorr448.partialSign(&n1.secnonce, sorted_sks3[1], ses) catch unreachable;
                const ps2 = schnorr448.partialSign(&n2.secnonce, sorted_sks3[2], ses) catch unreachable;
                const sig = schnorr448.partialSigAgg(&.{ ps0, ps1, ps2 }, ses) catch unreachable;
                std.mem.doNotOptimizeAway(&sig);
            }
            slot.* = elapsedNs(io, t0);
        }
        try printRow(stdout, "musig2 3-of-3 round-trip (full)", iters, recordStats(&samples, iters));
    }

    try stdout.print("+----------------------------------------+----------+--------------+--------------+-------------------+\n", .{});
    try stdout.flush();
}
