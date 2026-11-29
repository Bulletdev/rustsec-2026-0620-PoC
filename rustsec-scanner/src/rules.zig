const std = @import("std");
const types = @import("types.zig");
const parser = @import("parser.zig");

pub fn calculateScore(
    version_range: types.VersionRange,
    analyses: []const parser.FileAnalysis,
    surface: types.SurfaceIndicators,
    repo_name: []const u8,
) i32 {
    var merged = MergedAnalysis{};
    for (analyses) |a| {
        if (a.has_nightly) merged.has_nightly = true;
        if (a.has_avx512_backend) merged.has_avx512_backend = true;
        if (a.has_unstable_avx512) merged.has_unstable_avx512 = true;
        if (a.has_avx512ifma) merged.has_avx512ifma = true;
        if (a.has_avx512vl) merged.has_avx512vl = true;
        if (a.has_target_cpu_native) merged.has_target_cpu_native = true;
        if (a.has_simd_feature) merged.has_simd_feature = true;
        if (a.has_serial_override) merged.has_safe_override = true;
        if (a.has_simd_override) merged.has_safe_override = true;
        if (a.has_fiat_override) merged.has_safe_override = true;
    }

    var base_score = backendScore(version_range, merged);

    // org multiplier
    if (isHighValueOrg(repo_name)) {
        base_score += 15;
    }

    // surface multiplier
    const mult = surface.multiplier();
    const final_f: f32 = @as(f32, @floatFromInt(base_score)) * mult;
    const final_i: i32 = @intFromFloat(@min(@max(final_f, 0.0), 200.0));

    return @min(final_i, 100);
}

const MergedAnalysis = struct {
    has_nightly: bool = false,
    has_avx512_backend: bool = false,
    has_unstable_avx512: bool = false,
    has_avx512ifma: bool = false,
    has_avx512vl: bool = false,
    has_target_cpu_native: bool = false,
    has_simd_feature: bool = false,
    has_safe_override: bool = false,
};

fn backendScore(range: types.VersionRange, m: MergedAnalysis) i32 {
    if (m.has_safe_override) return 5;

    return switch (range) {
        .legacy => blk: {
            var s: i32 = 0;
            if (m.has_simd_feature) {
                s += 30;
                if (m.has_nightly) {
                    s += 20;
                    if (m.has_avx512ifma or m.has_target_cpu_native) s += 50;
                }
            }
            break :blk s;
        },
        .auto_detect => blk: {
            var s: i32 = 10;
            if (m.has_nightly) {
                s += 40;
                if (!m.has_safe_override) s += 30;
            }
            break :blk s;
        },
        .unstable => blk: {
            var s: i32 = 0;
            if (m.has_nightly) {
                s += 15;
                if (m.has_unstable_avx512 or m.has_avx512_backend) s += 50;
            }
            break :blk s;
        },
        .stable_v5 => blk: {
            var s: i32 = 0;
            if (m.has_avx512_backend) s += 50;
            if (m.has_avx512ifma or m.has_avx512vl) s += 40;
            if (m.has_target_cpu_native) s += 25;
            break :blk s;
        },
        .immune => 0,
    };
}

fn isHighValueOrg(repo_name: []const u8) bool {
    const slash_idx = std.mem.indexOfScalar(u8, repo_name, '/') orelse return false;
    const org = repo_name[0..slash_idx];

    for (types.HIGH_VALUE_ORGS) |hvo| {
        if (eqlLower(org, hvo)) return true;
    }
    return false;
}

fn eqlLower(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |ac, bc| {
        const al: u8 = if (ac >= 'A' and ac <= 'Z') ac + 32 else ac;
        const bl: u8 = if (bc >= 'A' and bc <= 'Z') bc + 32 else bc;
        if (al != bl) return false;
    }
    return true;
}

pub fn buildBackendEvidence(
    analyses: []const struct { path: []const u8, analysis: parser.FileAnalysis },
    allocator: std.mem.Allocator,
) !types.BackendEvidence {
    var evidence = types.BackendEvidence.init(allocator);

    for (analyses) |entry| {
        const a = entry.analysis;
        if (a.has_nightly) evidence.has_nightly = true;
        if (a.hasAnyAvx512()) evidence.has_avx512_flag = true;
        if (a.has_target_cpu_native) evidence.has_target_cpu_native = true;
        if (a.has_simd_feature) evidence.has_simd_feature = true;
        if (a.hasSafeOverride()) evidence.has_safe_override = true;

        for (a.matches.items) |m| {
            try evidence.entries.append(.{
                .file_path = entry.path,
                .line_number = m.line_number,
                .line_content = m.line_content,
                .pattern_matched = m.pattern,
            });
        }
    }

    return evidence;
}

test "auto_detect range nightly no override = high score" {
    const surface = types.SurfaceIndicators{
        .has_ed25519_dalek = true,
        .dependent_crates = std.ArrayList([]const u8).init(std.testing.allocator),
    };
    const analyses = [_]parser.FileAnalysis{
        .{
            .has_nightly = true,
            .matches = std.ArrayList(parser.PatternMatch).init(std.testing.allocator),
        },
    };
    const score = calculateScore(.auto_detect, &analyses, surface, "solana-labs/solana");
    try std.testing.expect(score >= 80);
}

test "immune range = zero score" {
    const surface = types.SurfaceIndicators{
        .dependent_crates = std.ArrayList([]const u8).init(std.testing.allocator),
    };
    const analyses = [_]parser.FileAnalysis{
        .{
            .has_nightly = true,
            .has_avx512_backend = true,
            .matches = std.ArrayList(parser.PatternMatch).init(std.testing.allocator),
        },
    };
    const score = calculateScore(.immune, &analyses, surface, "example/repo");
    try std.testing.expectEqual(@as(i32, 0), score);
}

test "safe override = low score" {
    const surface = types.SurfaceIndicators{
        .has_ed25519_dalek = true,
        .dependent_crates = std.ArrayList([]const u8).init(std.testing.allocator),
    };
    const analyses = [_]parser.FileAnalysis{
        .{
            .has_nightly = true,
            .has_serial_override = true,
            .matches = std.ArrayList(parser.PatternMatch).init(std.testing.allocator),
        },
    };
    const score = calculateScore(.auto_detect, &analyses, surface, "example/repo");
    try std.testing.expect(score < 20);
}
