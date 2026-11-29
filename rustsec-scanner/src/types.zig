const std = @import("std");

pub const SemVer = struct {
    major: u16,
    minor: u16,
    patch: u16,
    pre: ?[]const u8,

    pub const VULN_MIN = SemVer{ .major = 1, .minor = 1, .patch = 0, .pre = null };
    pub const VULN_MAX = SemVer{ .major = 5, .minor = 0, .patch = 0, .pre = null };
    pub const FIX_MIN = SemVer{ .major = 5, .minor = 1, .patch = 0, .pre = null };

    pub const V_1_1_0 = SemVer{ .major = 1, .minor = 1, .patch = 0, .pre = null };
    pub const V_3_2_1 = SemVer{ .major = 3, .minor = 2, .patch = 1, .pre = null };
    pub const V_4_0_0 = SemVer{ .major = 4, .minor = 0, .patch = 0, .pre = null };
    pub const V_4_1_3 = SemVer{ .major = 4, .minor = 1, .patch = 3, .pre = null };
    pub const V_4_2_0 = SemVer{ .major = 4, .minor = 2, .patch = 0, .pre = null };
    pub const V_5_0_0 = SemVer{ .major = 5, .minor = 0, .patch = 0, .pre = null };
    pub const V_5_0_0_RC = SemVer{ .major = 5, .minor = 0, .patch = 0, .pre = "rc" };
    pub const V_5_1_0 = SemVer{ .major = 5, .minor = 1, .patch = 0, .pre = null };

    pub fn order(a: SemVer, b: SemVer) std.math.Order {
        if (a.major != b.major) return std.math.order(a.major, b.major);
        if (a.minor != b.minor) return std.math.order(a.minor, b.minor);
        if (a.patch != b.patch) return std.math.order(a.patch, b.patch);
        // pre-release < release: "5.0.0-rc.1" < "5.0.0"
        if (a.pre != null and b.pre == null) return .lt;
        if (a.pre == null and b.pre != null) return .gt;
        return .eq;
    }

    pub fn gte(self: SemVer, other: SemVer) bool {
        return self.order(other) != .lt;
    }

    pub fn lte(self: SemVer, other: SemVer) bool {
        return self.order(other) != .gt;
    }

    pub fn lt(self: SemVer, other: SemVer) bool {
        return self.order(other) == .lt;
    }

    pub fn eql(self: SemVer, other: SemVer) bool {
        return self.order(other) == .eq;
    }

    pub fn inRange(self: SemVer, min: SemVer, max: SemVer) bool {
        return self.gte(min) and self.lte(max);
    }

    pub fn isVulnerable(self: SemVer) bool {
        return self.gte(VULN_MIN) and self.lte(VULN_MAX);
    }

    pub fn parse(input: []const u8) ?SemVer {
        var rest = input;
        const major = parseU16(&rest) orelse return null;
        if (rest.len == 0 or rest[0] != '.') return null;
        rest = rest[1..];
        const minor = parseU16(&rest) orelse return null;
        if (rest.len == 0 or rest[0] != '.') return null;
        rest = rest[1..];
        const patch = parseU16(&rest) orelse return null;

        var pre: ?[]const u8 = null;
        if (rest.len > 0 and rest[0] == '-') {
            pre = rest[1..];
        }

        return SemVer{
            .major = major,
            .minor = minor,
            .patch = patch,
            .pre = pre,
        };
    }

    fn parseU16(s: *[]const u8) ?u16 {
        var n: u16 = 0;
        var count: usize = 0;
        while (s.len > 0 and s.*[0] >= '0' and s.*[0] <= '9') {
            n = std.math.mul(u16, n, 10) catch return null;
            n = std.math.add(u16, n, @as(u16, s.*[0] - '0')) catch return null;
            s.* = s.*[1..];
            count += 1;
        }
        if (count == 0) return null;
        return n;
    }

    pub fn format(self: SemVer, buf: []u8) []const u8 {
        var stream = std.io.fixedBufferStream(buf);
        const w = stream.writer();
        w.print("{d}.{d}.{d}", .{ self.major, self.minor, self.patch }) catch return "";
        if (self.pre) |pre| {
            w.print("-{s}", .{pre}) catch return "";
        }
        return stream.getWritten();
    }
};

pub const VersionRange = enum {
    legacy, // 1.1.0 - 3.2.1
    auto_detect, // 4.0.0 - 4.1.3
    unstable, // 4.2.0 - 5.0.0-rc.1
    stable_v5, // 5.0.0
    immune, // < 1.1.0 or >= 5.1.0

    pub fn fromVersion(v: SemVer) VersionRange {
        if (!v.isVulnerable()) return .immune;
        if (v.inRange(SemVer.V_1_1_0, SemVer.V_3_2_1)) return .legacy;
        if (v.inRange(SemVer.V_4_0_0, SemVer.V_4_1_3)) return .auto_detect;
        if (v.gte(SemVer.V_4_2_0) and v.lt(SemVer.V_5_0_0)) return .unstable;
        if (v.major == 5 and v.minor == 0 and v.patch == 0 and v.pre != null) return .unstable;
        if (v.major == 5 and v.minor == 0 and v.patch == 0 and v.pre == null) return .stable_v5;
        return .immune;
    }

    pub fn label(self: VersionRange) []const u8 {
        return switch (self) {
            .legacy => "legacy (1.1.0-3.2.1)",
            .auto_detect => "auto-detect (4.0.0-4.1.3)",
            .unstable => "unstable (4.2.0-5.0.0-rc)",
            .stable_v5 => "stable v5 (5.0.0)",
            .immune => "immune",
        };
    }
};

pub const Classification = enum {
    critical,
    high,
    medium,
    low,
    info,

    pub fn label(self: Classification) []const u8 {
        return switch (self) {
            .critical => "CRIT",
            .high => "HIGH",
            .medium => "MED ",
            .low => "LOW ",
            .info => "INFO",
        };
    }

    pub fn ansiColor(self: Classification) []const u8 {
        return switch (self) {
            .critical => "\x1b[1;31m", // bold red
            .high => "\x1b[1;33m", // bold yellow
            .medium => "\x1b[1;36m", // bold cyan
            .low => "\x1b[0;37m", // white
            .info => "\x1b[0;90m", // gray
        };
    }

    pub fn fromScore(score: i32) Classification {
        if (score >= 80) return .critical;
        if (score >= 50) return .high;
        if (score >= 30) return .medium;
        if (score >= 10) return .low;
        return .info;
    }
};

pub const EvidenceEntry = struct {
    file_path: []const u8,
    line_number: u32,
    line_content: []const u8,
    pattern_matched: []const u8,
};

pub const BackendEvidence = struct {
    has_nightly: bool = false,
    has_avx512_flag: bool = false,
    has_target_cpu_native: bool = false,
    has_simd_feature: bool = false,
    has_safe_override: bool = false,
    entries: std.ArrayList(EvidenceEntry),

    pub fn init(allocator: std.mem.Allocator) BackendEvidence {
        return .{ .entries = std.ArrayList(EvidenceEntry).init(allocator) };
    }

    pub fn deinit(self: *BackendEvidence) void {
        self.entries.deinit();
    }
};

pub const SurfaceIndicators = struct {
    has_ed25519_dalek: bool = false,
    has_bulletproofs: bool = false,
    has_schnorrkel: bool = false,
    has_ristretto255: bool = false,
    has_zkp: bool = false,
    has_merlin: bool = false,
    has_sr25519: bool = false,
    dependent_crates: std.ArrayList([]const u8),

    pub fn init(allocator: std.mem.Allocator) SurfaceIndicators {
        return .{ .dependent_crates = std.ArrayList([]const u8).init(allocator) };
    }

    pub fn deinit(self: *SurfaceIndicators) void {
        self.dependent_crates.deinit();
    }

    pub fn multiplier(self: SurfaceIndicators) f32 {
        var m: f32 = 1.0;
        if (self.has_ed25519_dalek) m += 0.5;
        if (self.has_bulletproofs) m += 0.5;
        if (self.has_schnorrkel or self.has_sr25519) m += 0.4;
        if (self.has_ristretto255) m += 0.3;
        if (self.has_zkp) m += 0.3;
        if (self.has_merlin) m += 0.1;
        return m;
    }
};

pub const ProductType = enum {
    product, // deployable software (validator, server, wallet, CLI tool)
    library, // Rust crate / library (not directly exploitable for CVE)
    unknown, // could not determine

    pub fn label(self: ProductType) []const u8 {
        return switch (self) {
            .product => "PRODUCT",
            .library => "lib",
            .unknown => "?",
        };
    }

    pub fn emoji(self: ProductType) []const u8 {
        return switch (self) {
            .product => ">>>",
            .library => "   ",
            .unknown => " ? ",
        };
    }
};

pub const ScanResult = struct {
    repo_name: []const u8,
    repo_url: ?[]const u8 = null,
    crate_name: []const u8,
    version: SemVer,
    version_range: VersionRange,
    backend: BackendEvidence,
    surface: SurfaceIndicators,
    score: i32,
    classification: Classification,
    product_type: ProductType = .unknown,
    has_bounty_program: bool = false,

    pub fn deinit(self: *ScanResult) void {
        self.backend.deinit();
        self.surface.deinit();
    }
};

pub const ScanSummary = struct {
    total: u32 = 0,
    critical: u32 = 0,
    high: u32 = 0,
    medium: u32 = 0,
    low: u32 = 0,
    info: u32 = 0,
    skipped: u32 = 0,

    pub fn add(self: *ScanSummary, class: Classification) void {
        self.total += 1;
        switch (class) {
            .critical => self.critical += 1,
            .high => self.high += 1,
            .medium => self.medium += 1,
            .low => self.low += 1,
            .info => self.info += 1,
        }
    }
};

pub const TARGET_CRATES = [_][]const u8{
    "curve25519-dalek",
    "curve25519-dalek-ng",
    "curve25519-dalek-ml",
    "curve25519-dalek-fiat",
};

pub const SURFACE_CRATES = [_]struct { name: []const u8, field: []const u8 }{
    .{ .name = "ed25519-dalek", .field = "has_ed25519_dalek" },
    .{ .name = "bulletproofs", .field = "has_bulletproofs" },
    .{ .name = "schnorrkel", .field = "has_schnorrkel" },
    .{ .name = "ristretto255", .field = "has_ristretto255" },
    .{ .name = "zkp", .field = "has_zkp" },
    .{ .name = "merlin", .field = "has_merlin" },
    .{ .name = "sr25519", .field = "has_sr25519" },
};

pub const HIGH_VALUE_ORGS = [_][]const u8{
    "solana-labs",      "paritytech",      "nickel-org",    "AstarNetwork",
    "polkadot-fellows", "penumbra-zone",   "anoma",         "namada",
    "MystenLabs",       "aptos-labs",      "near",          "starkware-libs",
    "scroll-tech",      "matter-labs",     "zcash",         "mimblewimble",
    "monero-project",   "grin-community",  "beam-mw",       "iron-fish",
    "oasisprotocol",    "nymtech",         "aspect-build",  "sigstore",
    "rustls",           "briansmith",      "ledger",        "blockstream",
    "fireblocks",       "AgoraCyber",      "parity-bridges", "comit-network",
    "nickel-org",       "aspect-build",    "foundry-rs",    "paradigmxyz",
    "jito-foundation",  "marinade-finance","raydium-io",    "serum-dex",
    "coral-xyz",        "cardinal-labs",   "helium",        "chainflip-io",
    "webb-tools",       "manta-network",   "celo-org",      "worldcoin",
};

// Indicators in Cargo.toml that this is a product (binary), not a library
pub const PRODUCT_INDICATORS = [_][]const u8{
    "[[bin]]",
    "[bin]",
    "default-run",
    "autobins",
};

// Indicators in repo that this has a bounty program
pub const BOUNTY_INDICATORS = [_][]const u8{
    "SECURITY.md",
    "security@",
    "hackerone.com",
    "immunefi.com",
    "bugcrowd.com",
    "bug-bounty",
    "responsible-disclosure",
    "vulnerability-disclosure",
};
