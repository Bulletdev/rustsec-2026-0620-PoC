const std = @import("std");
const types = @import("types.zig");
const parser = @import("parser.zig");
const rules = @import("rules.zig");

pub const DEFAULT_QUERIES = [_][]const u8{
    "\"curve25519-dalek\" filename:Cargo.lock",
    "\"curve25519-dalek\" \"4.1.3\" filename:Cargo.lock",
    "\"curve25519-dalek\" \"4.1.2\" filename:Cargo.lock",
    "\"curve25519-dalek\" \"4.1.1\" filename:Cargo.lock",
    "\"curve25519-dalek\" \"4.1.0\" filename:Cargo.lock",
    "\"curve25519-dalek\" \"4.0.0\" filename:Cargo.lock",
    "\"curve25519-dalek\" \"5.0.0\" filename:Cargo.lock",
    "\"curve25519_dalek_backend\" \"avx512\"",
    "\"unstable_avx512\" \"curve25519\"",
    "\"avx512ifma\" filename:Cargo.toml",
    "\"target-cpu=native\" \"nightly\" filename:Dockerfile",
    "\"ed25519-dalek\" \"4.\" filename:Cargo.lock",
    "\"bulletproofs\" filename:Cargo.lock",
    "\"schnorrkel\" filename:Cargo.lock",
};

const CONFIG_FILES = [_][]const u8{
    "Cargo.lock",
    "Cargo.toml",
    "rust-toolchain.toml",
    "rust-toolchain",
    ".cargo/config.toml",
    ".cargo/config",
    "Dockerfile",
    "docker-compose.yml",
    "Makefile",
    "build.rs",
};

const API_BASE = "https://api.github.com";

pub const GitHubScanner = struct {
    token: []const u8,
    allocator: std.mem.Allocator,
    max_repos: u32,
    rate_remaining: u32 = 5000,
    verbose: bool = false,
    seen_repos: std.StringHashMap(void),

    pub fn init(token: []const u8, allocator: std.mem.Allocator, max_repos: u32, verbose: bool) GitHubScanner {
        return .{
            .token = token,
            .allocator = allocator,
            .max_repos = max_repos,
            .verbose = verbose,
            .seen_repos = std.StringHashMap(void).init(allocator),
        };
    }

    pub fn deinit(self: *GitHubScanner) void {
        self.seen_repos.deinit();
    }

    pub fn scan(self: *GitHubScanner, min_score: i32) !ScanOutput {
        var results = std.ArrayList(types.ScanResult).init(self.allocator);
        var summary = types.ScanSummary{};

        const stderr = std.io.getStdErr().writer();

        for (DEFAULT_QUERIES) |query| {
            if (self.seen_repos.count() >= self.max_repos) break;

            stderr.print("[SCAN] Query: {s}\n", .{query}) catch {};

            const repos = self.searchCode(query) catch |err| {
                stderr.print("[WARN] Query falhou: {}\n", .{err}) catch {};
                continue;
            };
            defer self.allocator.free(repos);

            for (repos) |repo_full_name| {
                if (self.seen_repos.contains(repo_full_name)) continue;
                self.seen_repos.put(repo_full_name, {}) catch continue;

                if (self.seen_repos.count() >= self.max_repos) break;

                stderr.print("[SCAN] Processando {s}...\n", .{repo_full_name}) catch {};

                const result = self.processRepo(repo_full_name) catch |err| {
                    stderr.print("[WARN] Erro em {s}: {}\n", .{ repo_full_name, err }) catch {};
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
        }

        sortResults(results.items);

        return .{ .results = results, .summary = summary };
    }

    fn searchCode(self: *GitHubScanner, query: []const u8) ![][]const u8 {
        self.checkRateLimit() catch {};

        var url_buf: [1024]u8 = undefined;
        var url_stream = std.io.fixedBufferStream(&url_buf);
        const uw = url_stream.writer();
        uw.writeAll(API_BASE ++ "/search/code?per_page=100&q=") catch return error.UrlTooLong;
        writeUrlEncoded(uw, query) catch return error.UrlTooLong;

        const body = try self.apiGet(url_stream.getWritten());
        defer self.allocator.free(body);

        // Minimal JSON extraction: find "full_name" values in "repository" objects
        var repo_names = std.ArrayList([]const u8).init(self.allocator);
        var unique = std.StringHashMap(void).init(self.allocator);
        defer unique.deinit();

        var pos: usize = 0;
        while (pos < body.len) {
            const needle = "\"full_name\"";
            const idx = std.mem.indexOf(u8, body[pos..], needle) orelse break;
            pos = pos + idx + needle.len;

            // find the colon, then the opening quote
            const colon = std.mem.indexOfScalar(u8, body[pos..], ':') orelse break;
            pos = pos + colon + 1;
            const quote_start = std.mem.indexOfScalar(u8, body[pos..], '"') orelse break;
            pos = pos + quote_start + 1;
            const quote_end = std.mem.indexOfScalar(u8, body[pos..], '"') orelse break;
            const name = body[pos .. pos + quote_end];
            pos = pos + quote_end + 1;

            if (!unique.contains(name)) {
                const duped = try self.allocator.dupe(u8, name);
                try unique.put(duped, {});
                try repo_names.append(duped);
            }
        }

        return try repo_names.toOwnedSlice();
    }

    fn processRepo(self: *GitHubScanner, repo_full_name: []const u8) !?types.ScanResult {
        // 1. Fetch Cargo.lock
        const lock_content = self.fetchFileContent(repo_full_name, "Cargo.lock") catch return null;
        defer self.allocator.free(lock_content);

        var packages = try parser.parseCargoLock(lock_content, self.allocator);
        defer packages.deinit();

        const found = parser.findTargetCrates(packages);
        const target = found.target orelse return null;
        if (!target.version.isVulnerable()) return null;

        const version_range = types.VersionRange.fromVersion(target.version);
        if (version_range == .immune) return null;

        // 2. Fetch and analyze config files
        const AnalysisEntry = struct { path: []const u8, analysis: parser.FileAnalysis };
        var analyses = std.ArrayList(AnalysisEntry).init(self.allocator);
        defer {
            for (analyses.items) |*a| a.analysis.deinit();
            analyses.deinit();
        }

        for (CONFIG_FILES[1..]) |config_file| { // skip Cargo.lock
            if (self.fetchFileContent(repo_full_name, config_file)) |content| {
                defer self.allocator.free(content);
                var analysis = try parser.analyzeFile(content, config_file, self.allocator);
                if (analysis.matches.items.len > 0) {
                    try analyses.append(.{ .path = try self.allocator.dupe(u8, config_file), .analysis = analysis });
                } else {
                    analysis.deinit();
                }
            } else |_| {}
        }

        // 3. Build surface indicators
        var surface = types.SurfaceIndicators.init(self.allocator);
        surface.has_ed25519_dalek = found.surface.ed25519_dalek;
        surface.has_bulletproofs = found.surface.bulletproofs;
        surface.has_schnorrkel = found.surface.schnorrkel;
        surface.has_ristretto255 = found.surface.ristretto255;
        surface.has_zkp = found.surface.zkp;
        surface.has_merlin = found.surface.merlin;
        surface.has_sr25519 = found.surface.sr25519;

        // 4. Score
        var analysis_slice = try self.allocator.alloc(parser.FileAnalysis, analyses.items.len);
        defer self.allocator.free(analysis_slice);
        for (analyses.items, 0..) |a, i| {
            analysis_slice[i] = a.analysis;
        }

        const score = rules.calculateScore(version_range, analysis_slice, surface, repo_full_name);

        // 5. Build evidence
        var evidence_entries = std.ArrayList(types.EvidenceEntry).init(self.allocator);
        for (analyses.items) |a| {
            for (a.analysis.matches.items) |m| {
                try evidence_entries.append(.{
                    .file_path = try self.allocator.dupe(u8, a.path),
                    .line_number = m.line_number,
                    .line_content = try self.allocator.dupe(u8, m.line_content),
                    .pattern_matched = try self.allocator.dupe(u8, m.pattern),
                });
            }
        }

        var backend = types.BackendEvidence.init(self.allocator);
        for (analysis_slice) |a| {
            if (a.has_nightly) backend.has_nightly = true;
            if (a.hasAnyAvx512()) backend.has_avx512_flag = true;
            if (a.has_target_cpu_native) backend.has_target_cpu_native = true;
            if (a.has_simd_feature) backend.has_simd_feature = true;
            if (a.hasSafeOverride()) backend.has_safe_override = true;
        }
        backend.entries = evidence_entries;

        const repo_url = try std.fmt.allocPrint(self.allocator, "https://github.com/{s}", .{repo_full_name});

        return types.ScanResult{
            .repo_name = try self.allocator.dupe(u8, repo_full_name),
            .repo_url = repo_url,
            .crate_name = try self.allocator.dupe(u8, target.name),
            .version = target.version,
            .version_range = version_range,
            .backend = backend,
            .surface = surface,
            .score = score,
            .classification = types.Classification.fromScore(score),
        };
    }

    fn fetchFileContent(self: *GitHubScanner, repo: []const u8, path: []const u8) ![]u8 {
        self.checkRateLimit() catch {};

        var url_buf: [512]u8 = undefined;
        var url_stream = std.io.fixedBufferStream(&url_buf);
        url_stream.writer().print("{s}/repos/{s}/contents/{s}", .{ API_BASE, repo, path }) catch return error.UrlTooLong;

        const body = try self.apiGet(url_stream.getWritten());
        defer self.allocator.free(body);

        // Extract "content" field (base64 encoded) from JSON response
        const content_needle = "\"content\"";
        const content_idx = std.mem.indexOf(u8, body, content_needle) orelse return error.ContentNotFound;
        var pos = content_idx + content_needle.len;
        const colon = std.mem.indexOfScalar(u8, body[pos..], ':') orelse return error.ContentNotFound;
        pos = pos + colon + 1;
        const quote_start = std.mem.indexOfScalar(u8, body[pos..], '"') orelse return error.ContentNotFound;
        pos = pos + quote_start + 1;

        // Collect base64 content (may span multiple lines with \n in JSON)
        var b64_buf = std.ArrayList(u8).init(self.allocator);
        defer b64_buf.deinit();

        while (pos < body.len and body[pos] != '"') {
            if (body[pos] == '\\' and pos + 1 < body.len and body[pos + 1] == 'n') {
                pos += 2;
                continue;
            }
            if (body[pos] == '\n' or body[pos] == '\r') {
                pos += 1;
                continue;
            }
            try b64_buf.append(body[pos]);
            pos += 1;
        }

        const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(b64_buf.items) catch return error.Base64Error;
        const decoded = try self.allocator.alloc(u8, decoded_len);
        std.base64.standard.Decoder.decode(decoded, b64_buf.items) catch {
            self.allocator.free(decoded);
            return error.Base64Error;
        };
        return decoded;
    }

    fn apiGet(self: *GitHubScanner, url: []const u8) ![]u8 {
        const auth_header = try std.fmt.allocPrint(self.allocator, "Authorization: Bearer {s}", .{self.token});
        defer self.allocator.free(auth_header);

        var child = std.process.Child.init(
            &.{
                "curl", "-s", "-f",
                "-H", auth_header,
                "-H", "Accept: application/vnd.github.v3+json",
                "-H", "X-GitHub-Api-Version: 2022-11-28",
                url,
            },
            self.allocator,
        );
        child.stdout_behavior = .Pipe;
        child.stderr_behavior = .Pipe;

        try child.spawn();
        const stdout = try child.stdout.?.readToEndAlloc(self.allocator, 10 * 1024 * 1024);
        const term = try child.wait();

        if (term.Exited != 0) {
            self.allocator.free(stdout);
            if (term.Exited == 22) {
                // curl -f returns 22 on HTTP 4xx/5xx
                std.time.sleep(5 * std.time.ns_per_s);
                return error.RateLimited;
            }
            return error.HttpError;
        }

        return stdout;
    }

    fn checkRateLimit(self: *GitHubScanner) !void {
        if (self.rate_remaining < 5) {
            const stderr = std.io.getStdErr().writer();
            stderr.print("[RATE] Aguardando rate limit reset...\n", .{}) catch {};
            std.time.sleep(60 * std.time.ns_per_s);
            self.rate_remaining = 100;
        }
        self.rate_remaining -|= 1;
    }

    fn writeUrlEncoded(w: anytype, s: []const u8) !void {
        for (s) |c| {
            switch (c) {
                ' ' => try w.writeAll("+"),
                '"' => try w.writeAll("%22"),
                '#' => try w.writeAll("%23"),
                '%' => try w.writeAll("%25"),
                '&' => try w.writeAll("%26"),
                '+' => try w.writeAll("%2B"),
                '=' => try w.writeAll("%3D"),
                else => try w.writeByte(c),
            }
        }
    }
};

pub const ScanOutput = struct {
    results: std.ArrayList(types.ScanResult),
    summary: types.ScanSummary,
};

fn sortResults(items: []types.ScanResult) void {
    std.mem.sort(types.ScanResult, items, {}, struct {
        fn lessThan(_: void, a: types.ScanResult, b: types.ScanResult) bool {
            return a.score > b.score;
        }
    }.lessThan);
}
