const std = @import("std");
const types = @import("types.zig");

const RESET = "\x1b[0m";
const BOLD = "\x1b[1m";
const DIM = "\x1b[2m";
const HEADER_LINE = "=" ** 78;

pub fn printResult(result: types.ScanResult, use_color: bool) void {
    const stdout = std.io.getStdOut().writer();
    printResultTo(stdout, result, use_color) catch {};
}

fn printResultTo(w: anytype, r: types.ScanResult, color: bool) !void {
    const c = if (color) r.classification.ansiColor() else "";
    const rst = if (color) RESET else "";
    const bold = if (color) BOLD else "";
    const dim = if (color) DIM else "";

    var ver_buf: [32]u8 = undefined;
    const ver_str = r.version.format(&ver_buf);

    const product_tag = if (r.product_type == .product and color)
        "\x1b[1;32m PRODUCT \x1b[0m"
    else if (r.product_type == .product)
        " PRODUCT"
    else
        "";

    const bounty_tag = if (r.has_bounty_program and color)
        " \x1b[1;35m$$\x1b[0m"
    else if (r.has_bounty_program)
        " $$"
    else
        "";

    try w.print("\n{s}[{s}]{s}{s}{s} {s}{s}{s}\n", .{
        c,
        r.classification.label(),
        rst,
        product_tag,
        bounty_tag,
        bold,
        r.repo_name,
        rst,
    });

    try w.print("       {s} {s} ({s})\n", .{
        r.crate_name,
        ver_str,
        r.version_range.label(),
    });

    try w.print("       Score: {d} | Backend: ", .{r.score});

    if (r.backend.has_safe_override) {
        try w.print("{s}override seguro{s}", .{ dim, rst });
    } else if (r.backend.has_avx512_flag) {
        try w.print("{s}AVX-512 confirmado{s}", .{ c, rst });
    } else if (r.backend.has_nightly and r.version_range == .auto_detect) {
        try w.print("{s}nightly sem override (auto-detect){s}", .{ c, rst });
    } else if (r.backend.has_nightly) {
        try w.writeAll("nightly");
    } else if (r.backend.has_target_cpu_native) {
        try w.writeAll("target-cpu=native");
    } else {
        try w.print("{s}sem evidencia{s}", .{ dim, rst });
    }

    try w.writeAll(" | Surface: ");
    var first = true;
    if (r.surface.has_ed25519_dalek) {
        try writeSurface(w, &first, "ed25519-dalek");
    }
    if (r.surface.has_bulletproofs) {
        try writeSurface(w, &first, "bulletproofs");
    }
    if (r.surface.has_schnorrkel or r.surface.has_sr25519) {
        try writeSurface(w, &first, "schnorrkel/sr25519");
    }
    if (r.surface.has_ristretto255) {
        try writeSurface(w, &first, "ristretto255");
    }
    if (r.surface.has_zkp) {
        try writeSurface(w, &first, "zkp");
    }
    if (first) {
        try w.print("{s}nenhum{s}", .{ dim, rst });
    }
    try w.writeByte('\n');

    if (r.backend.entries.items.len > 0) {
        try w.print("       {s}Evidence:{s}\n", .{ dim, rst });
        for (r.backend.entries.items) |e| {
            try w.print("         {s}:{d}  {s}\n", .{
                e.file_path,
                e.line_number,
                e.line_content,
            });
        }
    }
}

fn writeSurface(w: anytype, first: *bool, name: []const u8) !void {
    if (!first.*) try w.writeAll(", ");
    try w.writeAll(name);
    first.* = false;
}

pub fn printSummary(summary: types.ScanSummary, use_color: bool) void {
    const stdout = std.io.getStdOut().writer();
    printSummaryTo(stdout, summary, use_color) catch {};
}

fn printSummaryTo(w: anytype, s: types.ScanSummary, color: bool) !void {
    const bold = if (color) BOLD else "";
    const rst = if (color) RESET else "";
    const red = if (color) "\x1b[1;31m" else "";
    const yel = if (color) "\x1b[1;33m" else "";
    const cyn = if (color) "\x1b[1;36m" else "";

    try w.print("\n{s}\n", .{HEADER_LINE});
    try w.print("{s}RESUMO:{s} {d} repos varridos", .{ bold, rst, s.total + s.skipped });
    if (s.critical > 0) try w.print(" | {s}{d} CRIT{s}", .{ red, s.critical, rst });
    if (s.high > 0) try w.print(" | {s}{d} HIGH{s}", .{ yel, s.high, rst });
    if (s.medium > 0) try w.print(" | {s}{d} MED{s}", .{ cyn, s.medium, rst });
    if (s.low > 0) try w.print(" | {d} LOW", .{s.low});
    if (s.skipped > 0) try w.print(" | {d} SKIP", .{s.skipped});
    try w.print("\n{s}\n", .{HEADER_LINE});
}

pub fn printBanner(use_color: bool) void {
    const stdout = std.io.getStdOut().writer();
    const bold = if (use_color) BOLD else "";
    const rst = if (use_color) RESET else "";
    const red = if (use_color) "\x1b[1;31m" else "";

    stdout.print(
        \\{s}{s}
        \\  rustsec-scanner v0.1.0
        \\  RUSTSEC-2026-0620 - curve25519-dalek AVX-512 negate_lazy underflow
        \\{s}
        \\
    , .{ bold, red, rst }) catch {};
}

pub fn writeJsonResults(
    results: []const types.ScanResult,
    summary: types.ScanSummary,
    mode: []const u8,
    writer: anytype,
) !void {
    try writer.writeAll("{\n");
    try writer.writeAll("  \"scan_metadata\": {\n");
    try writer.print("    \"mode\": \"{s}\",\n", .{mode});
    try writer.print("    \"total_repos\": {d},\n", .{summary.total + summary.skipped});
    try writer.writeAll("    \"scanner_version\": \"0.1.0\",\n");
    try writer.writeAll("    \"advisory\": \"RUSTSEC-2026-0620\"\n");
    try writer.writeAll("  },\n");

    try writer.writeAll("  \"summary\": {\n");
    try writer.print("    \"critical\": {d},\n", .{summary.critical});
    try writer.print("    \"high\": {d},\n", .{summary.high});
    try writer.print("    \"medium\": {d},\n", .{summary.medium});
    try writer.print("    \"low\": {d},\n", .{summary.low});
    try writer.print("    \"info\": {d},\n", .{summary.info});
    try writer.print("    \"skipped\": {d}\n", .{summary.skipped});
    try writer.writeAll("  },\n");

    try writer.writeAll("  \"results\": [\n");
    for (results, 0..) |r, idx| {
        try writeJsonResult(r, writer);
        if (idx < results.len - 1) {
            try writer.writeAll(",\n");
        } else {
            try writer.writeByte('\n');
        }
    }
    try writer.writeAll("  ]\n");
    try writer.writeAll("}\n");
}

fn writeJsonResult(r: types.ScanResult, w: anytype) !void {
    var ver_buf: [32]u8 = undefined;
    const ver_str = r.version.format(&ver_buf);

    try w.writeAll("    {\n");
    try w.print("      \"repo_name\": \"{s}\",\n", .{r.repo_name});
    if (r.repo_url) |url| {
        try w.print("      \"repo_url\": \"{s}\",\n", .{url});
    } else {
        try w.writeAll("      \"repo_url\": null,\n");
    }
    try w.print("      \"crate_name\": \"{s}\",\n", .{r.crate_name});
    try w.print("      \"version\": \"{s}\",\n", .{ver_str});
    try w.print("      \"version_range\": \"{s}\",\n", .{r.version_range.label()});
    try w.print("      \"score\": {d},\n", .{r.score});
    try w.print("      \"classification\": \"{s}\",\n", .{@tagName(r.classification)});
    try w.print("      \"product_type\": \"{s}\",\n", .{r.product_type.label()});
    try w.print("      \"has_bounty_program\": {s},\n", .{boolStr(r.has_bounty_program)});

    try w.writeAll("      \"backend_evidence\": {\n");
    try w.print("        \"has_nightly\": {s},\n", .{boolStr(r.backend.has_nightly)});
    try w.print("        \"has_avx512_flag\": {s},\n", .{boolStr(r.backend.has_avx512_flag)});
    try w.print("        \"has_target_cpu_native\": {s},\n", .{boolStr(r.backend.has_target_cpu_native)});
    try w.print("        \"has_simd_feature\": {s},\n", .{boolStr(r.backend.has_simd_feature)});
    try w.print("        \"has_safe_override\": {s}\n", .{boolStr(r.backend.has_safe_override)});
    try w.writeAll("      },\n");

    try w.writeAll("      \"surface_indicators\": {\n");
    try w.print("        \"has_ed25519_dalek\": {s},\n", .{boolStr(r.surface.has_ed25519_dalek)});
    try w.print("        \"has_bulletproofs\": {s},\n", .{boolStr(r.surface.has_bulletproofs)});
    try w.print("        \"has_schnorrkel\": {s},\n", .{boolStr(r.surface.has_schnorrkel)});
    try w.print("        \"has_ristretto255\": {s},\n", .{boolStr(r.surface.has_ristretto255)});
    try w.print("        \"has_zkp\": {s}\n", .{boolStr(r.surface.has_zkp)});
    try w.writeAll("      },\n");

    try w.writeAll("      \"evidences\": [\n");
    for (r.backend.entries.items, 0..) |e, eidx| {
        try w.writeAll("        {\n");
        try w.print("          \"file\": \"{s}\",\n", .{e.file_path});
        try w.print("          \"line\": {d},\n", .{e.line_number});
        try writeJsonString(w, "          \"content\": \"", e.line_content);
        try w.writeAll("\",\n");
        try w.print("          \"pattern\": \"{s}\"\n", .{e.pattern_matched});
        if (eidx < r.backend.entries.items.len - 1) {
            try w.writeAll("        },\n");
        } else {
            try w.writeAll("        }\n");
        }
    }
    try w.writeAll("      ]\n");
    try w.writeAll("    }");
}

fn writeJsonString(w: anytype, prefix: []const u8, s: []const u8) !void {
    try w.writeAll(prefix);
    for (s) |c| {
        switch (c) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            else => try w.writeByte(c),
        }
    }
}

fn boolStr(b: bool) []const u8 {
    return if (b) "true" else "false";
}

pub fn writeMarkdownResults(
    results: []const types.ScanResult,
    summary: types.ScanSummary,
    writer: anytype,
) !void {
    try writer.writeAll("# RUSTSEC-2026-0620 Scan Report\n\n");
    try writer.writeAll("## Summary\n\n");
    try writer.print("| Metric | Count |\n|:---|---:|\n", .{});
    try writer.print("| Total scanned | {d} |\n", .{summary.total + summary.skipped});
    try writer.print("| Critical | {d} |\n", .{summary.critical});
    try writer.print("| High | {d} |\n", .{summary.high});
    try writer.print("| Medium | {d} |\n", .{summary.medium});
    try writer.print("| Low | {d} |\n", .{summary.low});
    try writer.print("| Skipped | {d} |\n\n", .{summary.skipped});

    try writer.writeAll("## Results\n\n");
    try writer.writeAll("| # | Classification | Repository | Version | Range | Score | Backend | Surface |\n");
    try writer.writeAll("|---:|:---|:---|:---|:---|---:|:---|:---|\n");

    for (results, 0..) |r, idx| {
        var ver_buf: [32]u8 = undefined;
        const ver_str = r.version.format(&ver_buf);

        var backend_buf: [64]u8 = undefined;
        var backend_stream = std.io.fixedBufferStream(&backend_buf);
        const bw = backend_stream.writer();
        if (r.backend.has_safe_override) {
            bw.writeAll("safe override") catch {};
        } else if (r.backend.has_avx512_flag) {
            bw.writeAll("AVX-512 confirmed") catch {};
        } else if (r.backend.has_nightly) {
            bw.writeAll("nightly") catch {};
        } else if (r.backend.has_target_cpu_native) {
            bw.writeAll("target-cpu=native") catch {};
        } else {
            bw.writeAll("-") catch {};
        }

        var surf_buf: [128]u8 = undefined;
        var surf_stream = std.io.fixedBufferStream(&surf_buf);
        const sw = surf_stream.writer();
        var sfirst = true;
        if (r.surface.has_ed25519_dalek) appendSurf(sw, &sfirst, "ed25519");
        if (r.surface.has_bulletproofs) appendSurf(sw, &sfirst, "bulletproofs");
        if (r.surface.has_schnorrkel) appendSurf(sw, &sfirst, "schnorrkel");
        if (r.surface.has_ristretto255) appendSurf(sw, &sfirst, "ristretto");
        if (r.surface.has_zkp) appendSurf(sw, &sfirst, "zkp");
        if (sfirst) sw.writeAll("-") catch {};

        try writer.print("| {d} | **{s}** | {s} | {s} | {s} | {d} | {s} | {s} |\n", .{
            idx + 1,
            r.classification.label(),
            r.repo_name,
            ver_str,
            r.version_range.label(),
            r.score,
            backend_stream.getWritten(),
            surf_stream.getWritten(),
        });
    }

    try writer.writeAll("\n## Evidence Details\n\n");
    for (results) |r| {
        if (r.backend.entries.items.len == 0) continue;
        try writer.print("### {s}\n\n", .{r.repo_name});
        for (r.backend.entries.items) |e| {
            try writer.print("- `{s}:{d}` - `{s}`\n", .{
                e.file_path,
                e.line_number,
                e.line_content,
            });
        }
        try writer.writeByte('\n');
    }
}

fn appendSurf(w: anytype, first: *bool, name: []const u8) void {
    if (!first.*) w.writeAll(", ") catch {};
    w.writeAll(name) catch {};
    first.* = false;
}
