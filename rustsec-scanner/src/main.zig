const std = @import("std");
const types = @import("types.zig");
const parser = @import("parser.zig");
const rules = @import("rules.zig");
const reporter = @import("reporter.zig");
const local = @import("local.zig");
const github = @import("github.zig");

const VERSION = "0.1.0";

const Mode = enum {
    local_scan,
    github_scan,
    single_repo,
    stdin_mode,
    help,
    version,
};

const Config = struct {
    mode: Mode = .help,
    local_dir: ?[]const u8 = null,
    repo_url: ?[]const u8 = null,
    github_token: ?[]const u8 = null,
    output_json: ?[]const u8 = null,
    output_md: ?[]const u8 = null,
    min_score: i32 = 10,
    max_repos: u32 = 500,
    no_color: bool = false,
    verbose: bool = false,
};

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const config = parseArgs(allocator) catch {
        printUsage();
        std.process.exit(1);
    };

    const use_color = !config.no_color and std.io.getStdOut().supportsAnsiEscapeCodes();

    switch (config.mode) {
        .help => {
            printUsage();
            return;
        },
        .version => {
            const stdout = std.io.getStdOut().writer();
            try stdout.print("rustsec-scanner {s}\n", .{VERSION});
            return;
        },
        .local_scan => {
            const dir = config.local_dir orelse {
                std.io.getStdErr().writer().writeAll("Erro: --local requer diretorio\n") catch {};
                std.process.exit(1);
            };
            reporter.printBanner(use_color);

            const stderr = std.io.getStdErr().writer();
            try stderr.print("[SCAN] Varrendo diretorio: {s}\n", .{dir});

            const output = try local.scanDirectory(dir, allocator, config.min_score);

            for (output.results.items) |r| {
                reporter.printResult(r, use_color);
            }
            reporter.printSummary(output.summary, use_color);

            try writeOutputFiles(config, output.results.items, output.summary, "local");
        },
        .github_scan => {
            const token = config.github_token orelse blk: {
                break :blk std.posix.getenv("GITHUB_TOKEN") orelse {
                    std.io.getStdErr().writer().writeAll("Erro: --github requer GITHUB_TOKEN (env ou --token)\n") catch {};
                    std.process.exit(1);
                };
            };
            reporter.printBanner(use_color);

            const stderr = std.io.getStdErr().writer();
            try stderr.print("[SCAN] Modo GitHub API (max {d} repos)\n", .{config.max_repos});

            var scanner = github.GitHubScanner.init(token, allocator, config.max_repos, config.verbose);
            defer scanner.deinit();

            const output = try scanner.scan(config.min_score);

            for (output.results.items) |r| {
                reporter.printResult(r, use_color);
            }
            reporter.printSummary(output.summary, use_color);

            try writeOutputFiles(config, output.results.items, output.summary, "github");
        },
        .single_repo => {
            const url = config.repo_url orelse {
                std.io.getStdErr().writer().writeAll("Erro: --repo requer URL\n") catch {};
                std.process.exit(1);
            };
            reporter.printBanner(use_color);

            const stderr = std.io.getStdErr().writer();
            try stderr.print("[SCAN] Clonando {s}...\n", .{url});

            var tmp_buf: [256]u8 = undefined;
            const tmp_dir = try std.fmt.bufPrint(&tmp_buf, "/tmp/rustsec-scan-{d}", .{std.time.timestamp()});

            if (!sparseClone(url, tmp_dir, allocator)) {
                try stderr.print("[ERRO] git clone falhou para {s}\n", .{url});
                std.process.exit(1);
            }

            var results = std.ArrayList(types.ScanResult).init(allocator);
            var summary = types.ScanSummary{};

            if (local.scanSingleRepo(tmp_dir, tmp_dir, allocator)) |maybe_result| {
                if (maybe_result) |r| {
                    if (r.score >= config.min_score) {
                        summary.add(r.classification);
                        reporter.printResult(r, use_color);
                        try results.append(r);
                    } else {
                        summary.skipped += 1;
                    }
                } else {
                    summary.skipped += 1;
                    try stderr.print("[INFO] Nenhum curve25519-dalek vulneravel encontrado\n", .{});
                }
            } else |err| {
                try stderr.print("[WARN] Erro ao processar: {}\n", .{err});
                summary.skipped += 1;
            }

            reporter.printSummary(summary, use_color);
            try writeOutputFiles(config, results.items, summary, "repo");

            // Cleanup
            var rm_result = std.process.Child.init(
                &.{ "rm", "-rf", tmp_dir },
                allocator,
            );
            _ = rm_result.spawnAndWait() catch {};
        },
        .stdin_mode => {
            reporter.printBanner(use_color);

            const stdin = std.io.getStdIn().reader();
            var all_results = std.ArrayList(types.ScanResult).init(allocator);
            var summary = types.ScanSummary{};

            var line_buf: [1024]u8 = undefined;
            while (stdin.readUntilDelimiter(&line_buf, '\n')) |line| {
                const trimmed = std.mem.trim(u8, line, " \t\r");
                if (trimmed.len == 0) continue;

                const stderr = std.io.getStdErr().writer();
                stderr.print("[SCAN] Processando {s}...\n", .{trimmed}) catch {};

                var tmp_buf: [256]u8 = undefined;
                const tmp_dir = std.fmt.bufPrint(&tmp_buf, "/tmp/rustsec-scan-{d}", .{std.time.timestamp()}) catch continue;

                if (!sparseClone(trimmed, tmp_dir, allocator)) {
                    summary.skipped += 1;
                    continue;
                }

                if (local.scanSingleRepo(tmp_dir, tmp_dir, allocator)) |maybe_result| {
                    if (maybe_result) |r| {
                        if (r.score >= config.min_score) {
                            summary.add(r.classification);
                            reporter.printResult(r, use_color);
                            all_results.append(r) catch {};
                        } else {
                            summary.skipped += 1;
                        }
                    } else {
                        summary.skipped += 1;
                    }
                } else |_| {
                    summary.skipped += 1;
                }

                var rm_result = std.process.Child.init(
                    &.{ "rm", "-rf", tmp_dir },
                    allocator,
                );
                _ = rm_result.spawnAndWait() catch {};
            } else |_| {}

            reporter.printSummary(summary, use_color);
            try writeOutputFiles(config, all_results.items, summary, "stdin");
        },
    }
}

fn sparseClone(url: []const u8, dest: []const u8, allocator: std.mem.Allocator) bool {
    // Use a shell script for sparse checkout - only fetch metadata files we need
    const script =
        \\set -e
        \\mkdir -p "$1"
        \\cd "$1"
        \\git init -q
        \\git remote add origin "$2"
        \\git config core.sparseCheckout true
        \\mkdir -p .git/info
        \\cat > .git/info/sparse-checkout << 'PATTERNS'
        \\Cargo.lock
        \\Cargo.toml
        \\rust-toolchain.toml
        \\rust-toolchain
        \\.cargo/config.toml
        \\.cargo/config
        \\Dockerfile
        \\docker-compose.yml
        \\Makefile
        \\Justfile
        \\build.rs
        \\SECURITY.md
        \\README.md
        \\.github/workflows/
        \\src/main.rs
        \\PATTERNS
        \\git pull --depth 1 -q origin HEAD 2>/dev/null || git pull --depth 1 -q origin main 2>/dev/null || git pull --depth 1 -q origin master 2>/dev/null
    ;

    var child = std.process.Child.init(
        &.{ "bash", "-c", script, "--", dest, url },
        allocator,
    );
    child.stdout_behavior = .Ignore;
    child.stderr_behavior = .Ignore;

    child.spawn() catch return false;
    const term = child.wait() catch return false;
    return term.Exited == 0;
}

fn writeOutputFiles(
    config: Config,
    results: []const types.ScanResult,
    summary: types.ScanSummary,
    mode: []const u8,
) !void {
    if (config.output_json) |path| {
        const file = if (path[0] == '/')
            try std.fs.createFileAbsolute(path, .{})
        else
            try std.fs.cwd().createFile(path, .{});
        defer file.close();
        try reporter.writeJsonResults(results, summary, mode, file.writer());
        const stderr = std.io.getStdErr().writer();
        try stderr.print("[OK] JSON salvo em: {s}\n", .{path});
    }

    if (config.output_md) |path| {
        const file = if (path[0] == '/')
            try std.fs.createFileAbsolute(path, .{})
        else
            try std.fs.cwd().createFile(path, .{});
        defer file.close();
        try reporter.writeMarkdownResults(results, summary, file.writer());
        const stderr = std.io.getStdErr().writer();
        try stderr.print("[OK] Markdown salvo em: {s}\n", .{path});
    }
}

fn parseArgs(allocator: std.mem.Allocator) !Config {
    var config = Config{};
    var args = try std.process.argsWithAllocator(allocator);
    defer args.deinit();

    _ = args.skip(); // skip program name

    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            config.mode = .help;
            return config;
        } else if (std.mem.eql(u8, arg, "--version")) {
            config.mode = .version;
            return config;
        } else if (std.mem.eql(u8, arg, "--local")) {
            config.mode = .local_scan;
            config.local_dir = args.next();
        } else if (std.mem.eql(u8, arg, "--github")) {
            config.mode = .github_scan;
        } else if (std.mem.eql(u8, arg, "--repo")) {
            config.mode = .single_repo;
            config.repo_url = args.next();
        } else if (std.mem.eql(u8, arg, "--stdin")) {
            config.mode = .stdin_mode;
        } else if (std.mem.eql(u8, arg, "--token")) {
            config.github_token = args.next();
        } else if (std.mem.eql(u8, arg, "--output-json")) {
            config.output_json = args.next();
        } else if (std.mem.eql(u8, arg, "--output-md")) {
            config.output_md = args.next();
        } else if (std.mem.eql(u8, arg, "--min-score")) {
            if (args.next()) |val| {
                config.min_score = std.fmt.parseInt(i32, val, 10) catch 10;
            }
        } else if (std.mem.eql(u8, arg, "--max-repos")) {
            if (args.next()) |val| {
                config.max_repos = std.fmt.parseInt(u32, val, 10) catch 500;
            }
        } else if (std.mem.eql(u8, arg, "--no-color")) {
            config.no_color = true;
        } else if (std.mem.eql(u8, arg, "--verbose") or std.mem.eql(u8, arg, "-v")) {
            config.verbose = true;
        }
    }

    return config;
}

fn printUsage() void {
    const stdout = std.io.getStdOut().writer();
    stdout.writeAll(
        \\rustsec-scanner - RUSTSEC-2026-0620 vulnerability scanner
        \\
        \\USAGE:
        \\  rustsec-scanner [OPTIONS] <MODE>
        \\
        \\MODES:
        \\  --local <DIR>       Scan local directory with Rust repos
        \\  --github            Scan via GitHub API (requires GITHUB_TOKEN)
        \\  --repo <URL>        Scan single repository (clones shallow)
        \\  --stdin             Read repository URLs from stdin (one per line)
        \\
        \\OUTPUT:
        \\  --output-json <PATH>  Export results as JSON
        \\  --output-md <PATH>    Export results as Markdown
        \\  --no-color            Disable ANSI colors
        \\
        \\FILTERS:
        \\  --min-score <N>       Minimum score to include (default: 10)
        \\  --max-repos <N>       Max repos to process in GitHub mode (default: 500)
        \\
        \\GITHUB:
        \\  --token <TOKEN>       GitHub token (default: env GITHUB_TOKEN)
        \\
        \\GENERAL:
        \\  --verbose, -v         Verbose debug output
        \\  --version             Show version
        \\  --help, -h            Show this help
        \\
        \\EXAMPLES:
        \\  rustsec-scanner --local ~/repos/rust-projects
        \\  rustsec-scanner --github --output-json results.json
        \\  rustsec-scanner --repo https://github.com/example/project
        \\  cat repos.txt | rustsec-scanner --stdin --min-score 50
        \\
    ) catch {};
}

test "semver tests" {
    _ = parser;
    _ = rules;
}
