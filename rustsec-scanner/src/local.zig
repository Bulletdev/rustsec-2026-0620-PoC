const std = @import("std");
const types = @import("types.zig");
const parser = @import("parser.zig");
const rules = @import("rules.zig");

const CONFIG_FILES = [_][]const u8{
    "rust-toolchain.toml",
    "rust-toolchain",
    ".cargo/config.toml",
    ".cargo/config",
    "Cargo.toml",
    "Dockerfile",
    "docker-compose.yml",
    "Makefile",
    "Justfile",
    "build.rs",
};

const CI_DIR = ".github/workflows";

pub fn scanDirectory(
    base_dir: []const u8,
    allocator: std.mem.Allocator,
    min_score: i32,
) !ScanOutput {
    var results = std.ArrayList(types.ScanResult).init(allocator);
    var summary = types.ScanSummary{};

    var repo_dirs = std.ArrayList([]const u8).init(allocator);
    defer repo_dirs.deinit();

    try findRepoDirs(base_dir, allocator, &repo_dirs);

    for (repo_dirs.items) |repo_dir| {
        const result = scanSingleRepo(repo_dir, base_dir, allocator) catch |err| {
            const stderr = std.io.getStdErr().writer();
            stderr.print("[WARN] Erro ao processar {s}: {}\n", .{ repo_dir, err }) catch {};
            summary.skipped += 1;
            continue;
        };

        if (result) |r| {
            if (r.score >= min_score) {
                summary.add(r.classification);
                try results.append(r);
            } else {
                summary.skipped += 1;
            }
        } else {
            summary.skipped += 1;
        }
    }

    sortResults(results.items);

    return .{ .results = results, .summary = summary };
}

pub const ScanOutput = struct {
    results: std.ArrayList(types.ScanResult),
    summary: types.ScanSummary,
};

fn findRepoDirs(base_dir: []const u8, allocator: std.mem.Allocator, out: *std.ArrayList([]const u8)) !void {
    // Check if base_dir itself is a repo
    const lock_path = try std.fs.path.join(allocator, &.{ base_dir, "Cargo.lock" });
    defer allocator.free(lock_path);

    if (fileExists(lock_path)) {
        const toml_path = try std.fs.path.join(allocator, &.{ base_dir, "Cargo.toml" });
        defer allocator.free(toml_path);
        if (fileExists(toml_path)) {
            try out.append(try allocator.dupe(u8, base_dir));
            return;
        }
    }

    // Walk subdirectories (1 level deep for now)
    var dir = std.fs.openDirAbsolute(base_dir, .{ .iterate = true }) catch return;
    defer dir.close();

    var iter = dir.iterate();
    while (try iter.next()) |entry| {
        if (entry.kind != .directory) continue;
        if (entry.name[0] == '.') continue;
        if (std.mem.eql(u8, entry.name, "target")) continue;
        if (std.mem.eql(u8, entry.name, "node_modules")) continue;

        const sub_dir = try std.fs.path.join(allocator, &.{ base_dir, entry.name });
        const sub_lock = try std.fs.path.join(allocator, &.{ sub_dir, "Cargo.lock" });
        defer allocator.free(sub_lock);

        if (fileExists(sub_lock)) {
            try out.append(sub_dir);
        } else {
            allocator.free(sub_dir);
            // Try one more level deep
            var sub_d = std.fs.openDirAbsolute(try std.fs.path.join(allocator, &.{ base_dir, entry.name }), .{ .iterate = true }) catch continue;
            defer sub_d.close();

            var sub_iter = sub_d.iterate();
            while (try sub_iter.next()) |sub_entry| {
                if (sub_entry.kind != .directory) continue;
                if (sub_entry.name[0] == '.') continue;
                if (std.mem.eql(u8, sub_entry.name, "target")) continue;

                const deep_dir = try std.fs.path.join(allocator, &.{ base_dir, entry.name, sub_entry.name });
                const deep_lock = try std.fs.path.join(allocator, &.{ deep_dir, "Cargo.lock" });
                defer allocator.free(deep_lock);

                if (fileExists(deep_lock)) {
                    try out.append(deep_dir);
                } else {
                    allocator.free(deep_dir);
                }
            }
        }
    }
}

pub fn scanSingleRepo(
    repo_dir: []const u8,
    base_dir: []const u8,
    allocator: std.mem.Allocator,
) !?types.ScanResult {
    // 1. Read and parse Cargo.lock
    const lock_path = try std.fs.path.join(allocator, &.{ repo_dir, "Cargo.lock" });
    defer allocator.free(lock_path);

    const lock_content = readFileAlloc(lock_path, allocator) catch return null;
    defer allocator.free(lock_content);

    var packages = try parser.parseCargoLock(lock_content, allocator);
    defer packages.deinit();

    // 2. Find target crates
    const found = parser.findTargetCrates(packages);
    const target = found.target orelse return null;

    if (!target.version.isVulnerable()) return null;

    const version_range = types.VersionRange.fromVersion(target.version);
    if (version_range == .immune) return null;

    // 3. Analyze config files
    const AnalysisEntry = struct { path: []const u8, analysis: parser.FileAnalysis };
    var analyses = std.ArrayList(AnalysisEntry).init(allocator);
    defer {
        for (analyses.items) |*a| a.analysis.deinit();
        analyses.deinit();
    }

    for (CONFIG_FILES) |config_file| {
        const config_path = try std.fs.path.join(allocator, &.{ repo_dir, config_file });
        defer allocator.free(config_path);

        if (readFileAlloc(config_path, allocator)) |content| {
            defer allocator.free(content);
            var analysis = try parser.analyzeFile(content, config_file, allocator);
            if (analysis.matches.items.len > 0) {
                try analyses.append(.{ .path = try allocator.dupe(u8, config_file), .analysis = analysis });
            } else {
                analysis.deinit();
            }
        } else |_| {}
    }

    // Scan CI workflow files
    const ci_dir_path = try std.fs.path.join(allocator, &.{ repo_dir, CI_DIR });
    defer allocator.free(ci_dir_path);

    if (std.fs.openDirAbsolute(ci_dir_path, .{ .iterate = true })) |*dir| {
        var d = dir.*;
        defer d.close();
        var ci_iter = d.iterate();
        while (try ci_iter.next()) |entry| {
            if (entry.kind != .file) continue;
            if (!std.mem.endsWith(u8, entry.name, ".yml") and !std.mem.endsWith(u8, entry.name, ".yaml")) continue;

            const ci_file_path = try std.fs.path.join(allocator, &.{ ci_dir_path, entry.name });
            defer allocator.free(ci_file_path);

            if (readFileAlloc(ci_file_path, allocator)) |content| {
                defer allocator.free(content);
                const rel_path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ CI_DIR, entry.name });
                var analysis = try parser.analyzeFile(content, rel_path, allocator);
                if (analysis.matches.items.len > 0) {
                    try analyses.append(.{ .path = rel_path, .analysis = analysis });
                } else {
                    analysis.deinit();
                    allocator.free(rel_path);
                }
            } else |_| {}
        }
    } else |_| {}

    // 4. Build surface indicators
    var surface = types.SurfaceIndicators.init(allocator);
    surface.has_ed25519_dalek = found.surface.ed25519_dalek;
    surface.has_bulletproofs = found.surface.bulletproofs;
    surface.has_schnorrkel = found.surface.schnorrkel;
    surface.has_ristretto255 = found.surface.ristretto255;
    surface.has_zkp = found.surface.zkp;
    surface.has_merlin = found.surface.merlin;
    surface.has_sr25519 = found.surface.sr25519;

    // 5. Build analysis slice for scoring
    var analysis_slice = try allocator.alloc(parser.FileAnalysis, analyses.items.len);
    defer allocator.free(analysis_slice);
    for (analyses.items, 0..) |a, i| {
        analysis_slice[i] = a.analysis;
    }

    // 6. Compute repo name
    const repo_name = if (std.mem.eql(u8, repo_dir, base_dir))
        std.fs.path.basename(repo_dir)
    else if (std.mem.startsWith(u8, repo_dir, base_dir) and repo_dir.len > base_dir.len + 1)
        repo_dir[base_dir.len + 1 ..]
    else
        repo_dir;

    // 7. Calculate score
    const score = rules.calculateScore(version_range, analysis_slice, surface, repo_name);

    // 8. Build backend evidence
    var evidence_entries = std.ArrayList(types.EvidenceEntry).init(allocator);
    for (analyses.items) |a| {
        for (a.analysis.matches.items) |m| {
            try evidence_entries.append(.{
                .file_path = try allocator.dupe(u8, a.path),
                .line_number = m.line_number,
                .line_content = try allocator.dupe(u8, m.line_content),
                .pattern_matched = try allocator.dupe(u8, m.pattern),
            });
        }
    }

    var backend = types.BackendEvidence.init(allocator);
    for (analysis_slice) |a| {
        if (a.has_nightly) backend.has_nightly = true;
        if (a.hasAnyAvx512()) backend.has_avx512_flag = true;
        if (a.has_target_cpu_native) backend.has_target_cpu_native = true;
        if (a.has_simd_feature) backend.has_simd_feature = true;
        if (a.hasSafeOverride()) backend.has_safe_override = true;
    }
    backend.entries = evidence_entries;

    // 9. Detect product vs library
    const product_type = detectProductType(repo_dir, allocator);
    const has_bounty = detectBountyProgram(repo_dir, allocator);

    // Boost score for products (CVE-worthy targets)
    const final_score = if (product_type == .product) @min(score + 10, 100) else score;

    return types.ScanResult{
        .repo_name = try allocator.dupe(u8, repo_name),
        .repo_url = null,
        .crate_name = try allocator.dupe(u8, target.name),
        .version = target.version,
        .version_range = version_range,
        .backend = backend,
        .surface = surface,
        .score = final_score,
        .classification = types.Classification.fromScore(final_score),
        .product_type = product_type,
        .has_bounty_program = has_bounty,
    };
}

fn detectProductType(repo_dir: []const u8, allocator: std.mem.Allocator) types.ProductType {
    // Check Cargo.toml for [[bin]] section (indicates binary/product, not library)
    const toml_path = std.fs.path.join(allocator, &.{ repo_dir, "Cargo.toml" }) catch return .unknown;
    defer allocator.free(toml_path);

    if (readFileAlloc(toml_path, allocator)) |content| {
        defer allocator.free(content);
        for (types.PRODUCT_INDICATORS) |indicator| {
            if (std.mem.indexOf(u8, content, indicator) != null) return .product;
        }
        // If only [lib] and no [[bin]], it's a library
        if (std.mem.indexOf(u8, content, "[lib]") != null) return .library;
        // Check for src/main.rs (implicit binary)
        const main_path = std.fs.path.join(allocator, &.{ repo_dir, "src/main.rs" }) catch return .unknown;
        defer allocator.free(main_path);
        if (fileExists(main_path)) return .product;
        return .unknown;
    } else |_| {
        return .unknown;
    }
}

fn detectBountyProgram(repo_dir: []const u8, allocator: std.mem.Allocator) bool {
    // Check for SECURITY.md
    const security_path = std.fs.path.join(allocator, &.{ repo_dir, "SECURITY.md" }) catch return false;
    defer allocator.free(security_path);
    if (fileExists(security_path)) {
        if (readFileAlloc(security_path, allocator)) |content| {
            defer allocator.free(content);
            for (types.BOUNTY_INDICATORS) |indicator| {
                if (std.mem.indexOf(u8, content, indicator) != null) return true;
            }
        } else |_| {}
        return true; // SECURITY.md exists, likely has disclosure process
    }

    // Check README for bounty mentions
    const readme_path = std.fs.path.join(allocator, &.{ repo_dir, "README.md" }) catch return false;
    defer allocator.free(readme_path);
    if (readFileAlloc(readme_path, allocator)) |content| {
        defer allocator.free(content);
        for (types.BOUNTY_INDICATORS) |indicator| {
            if (std.mem.indexOf(u8, content, indicator) != null) return true;
        }
    } else |_| {}

    return false;
}

fn readFileAlloc(path: []const u8, allocator: std.mem.Allocator) ![]u8 {
    const file = try std.fs.openFileAbsolute(path, .{});
    defer file.close();
    return try file.readToEndAlloc(allocator, 10 * 1024 * 1024); // 10MB max
}

fn fileExists(path: []const u8) bool {
    std.fs.accessAbsolute(path, .{}) catch return false;
    return true;
}

fn sortResults(items: []types.ScanResult) void {
    std.mem.sort(types.ScanResult, items, {}, struct {
        fn lessThan(_: void, a: types.ScanResult, b: types.ScanResult) bool {
            return a.score > b.score; // descending
        }
    }.lessThan);
}
