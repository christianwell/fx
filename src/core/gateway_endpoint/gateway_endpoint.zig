//! An AI Gateway on this machine: the `gateway_endpoint` settings object, the
//! key file it names, and the text fx shows when either cannot be used. The
//! module front door. The key file is one file in fx's folder; fx only reads
//! it and never writes or deletes it.

const std = @import("std");
const gateway_route = @import("../shared/gateway_route.zig");
const io_mod = @import("../shared/io.zig");
const profile_paths = @import("../shared/profile_paths.zig");
const gateway_base_url = @import("../shared/gateway_base_url.zig");
const types = @import("../shared/types.zig");

const Allocator = std.mem.Allocator;

/// The key after trimming, and the key file on disk, inclusive: the bound
/// fx's own key file store uses.
pub const max_key_bytes = 8 * 1024;
/// The longest `base_url` the settings accept: `http://127.0.0.1:65535/`.
pub const max_base_url_bytes = 23;
pub const max_key_file_name_bytes = 64;

pub const KeyFileName = struct {
    len: u8,
    bytes: [max_key_file_name_bytes]u8,

    /// Checks `text` against the key file name rule (`isKeyFileName`).
    pub fn init(text: []const u8) error{GatewayEndpointKeyFileNameInvalid}!KeyFileName {
        if (!isKeyFileName(text)) return error.GatewayEndpointKeyFileNameInvalid;
        var name: KeyFileName = .{ .len = @intCast(text.len), .bytes = @splat(0) };
        @memcpy(name.bytes[0..text.len], text);
        return name;
    }

    pub fn slice(self: *const KeyFileName) []const u8 {
        return self.bytes[0..self.len];
    }

    pub fn eql(self: *const KeyFileName, other: *const KeyFileName) bool {
        return std.mem.eql(u8, self.slice(), other.slice());
    }
};

pub const Config = struct {
    /// The saved loopback address.
    origin: gateway_route.LoopbackOrigin,
    key_file: KeyFileName,
};

pub const Loaded = struct {
    key: []u8,
    route: gateway_route.GatewayRoute,
};

pub const LoadError = error{
    GatewayEndpointNotConfigured,
    GatewayEndpointInvalid,
    GatewayEndpointBaseUrlInvalid,
    GatewayEndpointKeyFileNameInvalid,
    GatewayEndpointKeyFileMissing,
    GatewayEndpointKeyFileNotRegular,
    GatewayEndpointKeyFileNotOwned,
    GatewayEndpointKeyFileInsecure,
    GatewayEndpointKeyFileLinked,
    GatewayEndpointKeyFileTooLarge,
    GatewayEndpointKeyFileEmpty,
    GatewayEndpointKeyFileMalformed,
    GatewayEndpointKeyFileUnreadable,
    GatewayEndpointUnsupported,
    GatewayEndpointOverrideTooLong,
};

// ---------------------------------------------------------------------------
// The settings object. Pure: no I/O, no clock, no allocation.

/// The JSON Schema patterns of the object's members, which `settings_keys`
/// publishes. `parse` accepts exactly the strings these accept; a test runs one
/// table through both.
pub const base_url_pattern = "^http://(127\\.0\\.0\\.1|\\[::1\\]):(6553[0-5]|655[0-2][0-9]|65[0-4][0-9]{2}|6[0-4][0-9]{3}|[1-5][0-9]{4}|[1-9][0-9]{0,3})/?$";
pub const key_file_pattern = "^[A-Za-z0-9][A-Za-z0-9._-]{0,59}\\.key$";

pub fn parse(value: std.json.Value) LoadError!Config {
    if (value != .object) return error.GatewayEndpointInvalid;
    const object = value.object;
    const base_url = stringMember(object, "base_url") orelse return error.GatewayEndpointInvalid;
    const key_file = stringMember(object, "key_file") orelse return error.GatewayEndpointInvalid;
    const origin = gateway_route.parseLoopbackOrigin(base_url) orelse return error.GatewayEndpointBaseUrlInvalid;
    const name = try KeyFileName.init(key_file);
    return .{ .origin = origin, .key_file = name };
}

fn stringMember(object: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const member = object.get(name) orelse return null;
    return if (member == .string) member.string else null;
}

/// One name inside fx's folder: no `/`, no `..`, no absolute path, so the
/// settings can never make fx read another file and send it to a port.
pub fn isKeyFileName(name: []const u8) bool {
    if (name.len < ".key".len + 1 or name.len > max_key_file_name_bytes) return false;
    if (!std.mem.endsWith(u8, name, ".key")) return false;
    if (!std.ascii.isAlphanumeric(name[0])) return false;
    for (name[0 .. name.len - ".key".len]) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '.' and c != '_' and c != '-') return false;
    }
    return true;
}

/// One rule for every key fx reads: leading and trailing space,
/// tab, CR and LF go; what remains is 1 to 8192 bytes, each `0x21` to `0x7E`.
/// Returns a slice of `bytes`. fx does not interpret the key.
pub fn validateKey(bytes: []const u8) LoadError![]const u8 {
    const key = std.mem.trim(u8, bytes, " \t\r\n");
    if (key.len == 0) return error.GatewayEndpointKeyFileEmpty;
    if (key.len > max_key_bytes) return error.GatewayEndpointKeyFileMalformed;
    for (key) |c| if (c < 0x21 or c > 0x7e) return error.GatewayEndpointKeyFileMalformed;
    return key;
}

/// `err` as one of this module's load errors, or null.
pub fn asLoadError(err: anyerror) ?LoadError {
    inline for (comptime @typeInfo(LoadError).error_set.error_names.?) |name| {
        if (err == @field(anyerror, name)) return @field(LoadError, name);
    }
    return null;
}

/// Whether the gateway endpoint is the active, failed, or saved source for a
/// Gateway session. Single owner for `StartupState` and `auth_runtime.Runtime`.
pub fn isSelected(
    host_managed: bool,
    active_source: ?types.CredentialSource,
    failed_source: ?types.CredentialSource,
    preferred_source: ?types.CredentialSource,
) bool {
    if (host_managed) return false;
    if (active_source) |source| return source == .gateway_endpoint;
    if (failed_source) |source| if (source == .gateway_endpoint) return true;
    return preferred_source == .gateway_endpoint;
}

/// Shared text when the gateway endpoint is selected and unavailable.
pub fn unavailableText() []const u8 {
    return profile_paths.displayText(text_unavailable);
}

/// The failure text for `err` when it is a gateway endpoint error, otherwise
/// `unavailableText()`.
pub fn unavailableMessage(err: ?anyerror) []const u8 {
    if (err) |e| if (failureText(e)) |text| return text;
    return unavailableText();
}

/// The text for one load failure, or null for an error this module does not
/// name. Marked `noinline` so callers share one copy of the switch.
pub noinline fn failureText(err: anyerror) ?[]const u8 {
    return switch (err) {
        error.GatewayEndpointNotConfigured => profile_paths.displayText(text_not_configured),
        error.GatewayEndpointInvalid => profile_paths.displayText(text_invalid),
        error.GatewayEndpointBaseUrlInvalid => text_base_url_invalid,
        error.GatewayEndpointKeyFileNameInvalid => text_key_file_name_invalid,
        error.GatewayEndpointKeyFileMissing => text_key_file_missing,
        error.GatewayEndpointKeyFileNotRegular => text_key_file_not_regular,
        error.GatewayEndpointKeyFileNotOwned => text_key_file_not_owned,
        error.GatewayEndpointKeyFileInsecure => text_key_file_insecure,
        error.GatewayEndpointKeyFileLinked => text_key_file_linked,
        error.GatewayEndpointKeyFileTooLarge => text_key_file_too_large,
        error.GatewayEndpointKeyFileEmpty => text_key_file_empty,
        error.GatewayEndpointKeyFileMalformed => text_key_file_malformed,
        error.GatewayEndpointKeyFileUnreadable => text_key_file_unreadable,
        error.GatewayEndpointUnsupported => text_unsupported,
        error.GatewayEndpointOverrideTooLong => text_override_too_long,
        else => null,
    };
}

const text_unavailable = "Gateway endpoint is unavailable. Check gateway_endpoint in ~/.fx/settings.json and its key file.";
const text_not_configured = "Gateway endpoint is not configured in ~/.fx/settings.json.";
const text_invalid = "gateway_endpoint in ~/.fx/settings.json must have base_url and key_file.";
const text_base_url_invalid = "gateway_endpoint.base_url must be http://127.0.0.1:<port> or http://[::1]:<port>.";
const text_key_file_name_invalid = "gateway_endpoint.key_file must be a .key filename with no folder.";
const text_key_file_missing = "The gateway endpoint key file is missing.";
const text_key_file_not_regular = "Gateway endpoint key file must be a regular file.";
const text_key_file_not_owned = "Gateway endpoint key file is owned by another user.";
const text_key_file_insecure = "Other users can read the gateway endpoint key file; run chmod 600.";
const text_key_file_linked = "Gateway endpoint key file must not be hard-linked.";
const text_key_file_too_large = "Gateway endpoint key file is larger than 8192 bytes.";
const text_key_file_empty = "Gateway endpoint key file is empty.";
const text_key_file_malformed = "Gateway endpoint key file has invalid characters.";
const text_key_file_unreadable = "Could not read the gateway endpoint key file.";
const text_unsupported = "Gateway endpoint is not supported in this build.";
const text_override_too_long = "FX_GATEWAY_BASE_URL or FX_GATEWAY_CHAT_URL is longer than 128 bytes.";

fn formatNotAnswering(buf: []u8, route: gateway_route.GatewayRoute, prefix: []const u8, suffix: []const u8) ?[]const u8 {
    var base_buf: [gateway_route.max_url_bytes]u8 = undefined;
    const base = route.baseUrl(&base_buf) orelse return null;
    const total = prefix.len + base.len + suffix.len;
    if (total > buf.len) return null;
    @memcpy(buf[0..prefix.len], prefix);
    @memcpy(buf[prefix.len..][0..base.len], base);
    @memcpy(buf[prefix.len + base.len ..][0..suffix.len], suffix);
    return buf[0..total];
}

/// The retry status's words while the endpoint `route` names does not take
/// the connection. Null for any other route, and when the words do not fit `buf`.
pub fn notAnsweringCause(buf: []u8, route: gateway_route.GatewayRoute) ?[]const u8 {
    return formatNotAnswering(buf, route, "Gateway endpoint ", " is not answering");
}

/// The failure's words when fx stops trying the endpoint `route` names.
/// Null as for `notAnsweringCause`.
pub fn notAnsweringDetail(buf: []u8, route: gateway_route.GatewayRoute) ?[]const u8 {
    return formatNotAnswering(buf, route, "the gateway endpoint at ", " is not answering; start it or change gateway_endpoint.base_url");
}

test "a gateway endpoint that does not answer is named by its address, and no other route is" {
    var buf: [160]u8 = undefined;
    const route = try gateway_route.resolve("http://127.0.0.1:8787", .{});
    try std.testing.expectEqualStrings("Gateway endpoint http://127.0.0.1:8787 is not answering", notAnsweringCause(&buf, route).?);
    var detail_buf: [256]u8 = undefined;
    try std.testing.expectEqualStrings(
        "the gateway endpoint at http://127.0.0.1:8787 is not answering; start it or change gateway_endpoint.base_url",
        notAnsweringDetail(&detail_buf, route).?,
    );
    try std.testing.expect(notAnsweringCause(&buf, .public) == null);
    try std.testing.expect(notAnsweringCause(&buf, .unavailable) == null);
    try std.testing.expect(notAnsweringDetail(&detail_buf, .public) == null);
    // The longest base an override allows still fits the status line's 160
    // bytes, or gives no words, so the status keeps its general cause.
    var long_base: [gateway_route.max_url_bytes]u8 = @splat('9');
    @memcpy(long_base[0.."http://127.0.0.1:".len], "http://127.0.0.1:");
    const long_route = try gateway_route.resolve(&long_base, .{ .chat_url = "http://127.0.0.1:1" });
    if (notAnsweringCause(&buf, long_route)) |text| try std.testing.expect(text.len <= buf.len);
}

// ---------------------------------------------------------------------------
// Files and environment.

const key_file_store = @import("key_file.zig");

/// The two environment overrides, each only when `gateway_base_url.decide`
/// accepts it, the rule every other reader of them applies. The base
/// override moves chat too; the chat override moves chat alone.
pub fn overrides() gateway_route.Overrides {
    return .{
        .base_url = acceptedOverride(gateway_base_url.env_name),
        .chat_url = acceptedOverride("FX_GATEWAY_CHAT_URL"),
    };
}

fn acceptedOverride(name: []const u8) ?[]const u8 {
    return switch (gateway_base_url.decide(io_mod.getenv(name))) {
        .accepted => |value| value,
        .unset, .refused => null,
    };
}

/// Resolves a saved loopback origin against the environment overrides.
pub fn resolveRoute(origin: gateway_route.LoopbackOrigin) LoadError!gateway_route.GatewayRoute {
    var origin_buf: [gateway_route.max_url_bytes]u8 = undefined;
    return gateway_route.resolve(origin.format(&origin_buf), overrides()) catch error.GatewayEndpointOverrideTooLong;
}

/// The resolved base URL for display in status/doctor, or null when overrides
/// exceed the route buffer. Caller owns the returned slice.
pub noinline fn baseUrlAlloc(alloc: Allocator, origin: gateway_route.LoopbackOrigin) Allocator.Error!?[]u8 {
    const resolved = resolveRoute(origin) catch return null;
    var buf: [gateway_route.max_url_bytes]u8 = undefined;
    const base = resolved.baseUrl(&buf) orelse return null;
    return try alloc.dupe(u8, base);
}

/// Resolves `config`'s route and loads its key in one call. Caller owns the
/// key and frees it with `secret.zeroAndFree`.
pub fn load(alloc: Allocator, config: Config) (Allocator.Error || LoadError)!Loaded {
    const route = try resolveRoute(config.origin);
    const key = try loadKey(alloc, config);
    return .{ .key = key, .route = route };
}

/// Reads and checks the key `config` names in fx's folder. The caller owns
/// the key and frees it with `secret.zeroAndFree`.
pub fn loadKey(alloc: Allocator, config: Config) (Allocator.Error || LoadError)![]u8 {
    if (comptime !key_file_store.supported) return error.GatewayEndpointUnsupported;
    var folder = key_file_store.Folder.open(alloc) catch return error.GatewayEndpointKeyFileUnreadable;
    defer folder.close();
    return key_file_store.load(alloc, folder, config.key_file.slice(), .{});
}

/// The key file `config` names is there and passes every check that needs
/// no read. For the source inventory, which must not read secrets.
pub fn checkKeyFile(alloc: Allocator, config: Config) LoadError!void {
    if (comptime !key_file_store.supported) return error.GatewayEndpointUnsupported;
    var folder = key_file_store.Folder.open(alloc) catch return error.GatewayEndpointKeyFileUnreadable;
    defer folder.close();
    return key_file_store.checkPresent(folder, config.key_file.slice(), .{});
}

test {
    _ = key_file_store;
}

test "parse accepts a hand-written object and drops the trailing slash" {
    const alloc = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc,
        \\{"base_url":"http://127.0.0.1:8787/","key_file":"my-gateway.key","note":1}
    , .{});
    defer parsed.deinit();
    const config = try parse(parsed.value);
    var buf: [gateway_route.max_url_bytes]u8 = undefined;
    try std.testing.expectEqualStrings("http://127.0.0.1:8787", config.origin.format(&buf));
    try std.testing.expectEqualStrings("my-gateway.key", config.key_file.slice());
}

test "parse accepts the IPv6 loopback address" {
    const alloc = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc,
        \\{"base_url":"http://[::1]:8787/","key_file":"a.key"}
    , .{});
    defer parsed.deinit();
    const config = try parse(parsed.value);
    var buf: [gateway_route.max_url_bytes]u8 = undefined;
    try std.testing.expectEqualStrings("http://[::1]:8787", config.origin.format(&buf));
}

test "parse names what is wrong with the object" {
    const alloc = std.testing.allocator;
    const Case = struct { json: []const u8, err: LoadError };
    for ([_]Case{
        .{ .json = "[]", .err = error.GatewayEndpointInvalid },
        .{ .json = "{\"key_file\":\"a.key\"}", .err = error.GatewayEndpointInvalid },
        .{ .json = "{\"base_url\":\"http://127.0.0.1:1\"}", .err = error.GatewayEndpointInvalid },
        .{ .json = "{\"base_url\":8787,\"key_file\":\"a.key\"}", .err = error.GatewayEndpointInvalid },
        .{ .json = "{\"base_url\":\"http://localhost:8787\",\"key_file\":\"a.key\"}", .err = error.GatewayEndpointBaseUrlInvalid },
        .{ .json = "{\"base_url\":\"http://[::1]:8787/v1\",\"key_file\":\"a.key\"}", .err = error.GatewayEndpointBaseUrlInvalid },
        .{ .json = "{\"base_url\":\"http://127.0.0.1:8787?a=1\",\"key_file\":\"a.key\"}", .err = error.GatewayEndpointBaseUrlInvalid },
        .{ .json = "{\"base_url\":\"http://127.0.0.1:8787#a\",\"key_file\":\"a.key\"}", .err = error.GatewayEndpointBaseUrlInvalid },
        .{ .json = "{\"base_url\":\"http://127.0.0.1:8787\",\"key_file\":\"../a.key\"}", .err = error.GatewayEndpointKeyFileNameInvalid },
    }) |case| {
        const parsed = try std.json.parseFromSlice(std.json.Value, alloc, case.json, .{});
        defer parsed.deinit();
        try std.testing.expectError(case.err, parse(parsed.value));
    }
}

/// A small matcher for the two schema patterns above, so the test below can
/// hold the parser to what the schema publishes without a regex engine.
const PatternCheck = struct {
    fn baseUrl(text: []const u8) bool {
        const prefix: []const u8 = if (std.mem.startsWith(u8, text, "http://127.0.0.1:"))
            "http://127.0.0.1:"
        else if (std.mem.startsWith(u8, text, "http://[::1]:"))
            "http://[::1]:"
        else
            return false;
        var port = text[prefix.len..];
        if (std.mem.endsWith(u8, port, "/")) port = port[0 .. port.len - 1];
        if (port.len == 0 or port.len > 5) return false;
        for (port) |c| if (!std.ascii.isDigit(c)) return false;
        if (port[0] == '0') return false;
        const value = std.fmt.parseInt(u32, port, 10) catch return false;
        return value >= 1 and value <= 65535;
    }
};

test "the parser and the published patterns agree on one table" {
    const urls = [_][]const u8{
        "http://127.0.0.1:1",      "http://127.0.0.1:8787",    "http://127.0.0.1:8787/", "http://127.0.0.1:65535",
        "http://127.0.0.1:65535/", "http://127.0.0.1:0",       "http://127.0.0.1:65536", "http://127.0.0.1:08787",
        "http://127.0.0.1:",       "http://127.0.0.1",         "HTTP://127.0.0.1:8787",  "https://127.0.0.1:8787",
        "http://127.0.0.1:8787//", "http://127.0.0.1:8787/v1", "http://localhost:8787",  "http://[::1]:8787",
        "http://127.0.0.1:99999",  "http://127.0.0.2:8787",    " http://127.0.0.1:8787", "http://127.0.0.1:8787 ",
        "http://[::1]:1",          "http://[::1]:65535/",      "http://[::1]:0",         "http://[::1]:",
        "http://[::1]",            "http://[::1]:8787/v1",     "http://[::2]:8787",      "http://[0:0:0:0:0:0:0:1]:8787",
        "http://[::1]8787",        "http://::1:8787",          "http://[::1]:8787?a",    "http://127.0.0.1:8787#a",
    };
    for (urls) |u| {
        try std.testing.expectEqual(PatternCheck.baseUrl(u), gateway_route.parseLoopbackOrigin(u) != null);
    }
    const names = [_][]const u8{ "a.key", "A-b_c.d.key", ".key", "-a.key", "a.KEY", "a/b.key", "a key.key", "a.key.txt" };
    const expected = [_]bool{ true, true, false, false, false, false, false, false };
    for (names, expected) |name, want| try std.testing.expectEqual(want, isKeyFileName(name));
    var longest: [max_key_file_name_bytes]u8 = @splat('a');
    @memcpy(longest[max_key_file_name_bytes - 4 ..], ".key");
    try std.testing.expect(isKeyFileName(&longest));
    var too_long: [max_key_file_name_bytes + 1]u8 = @splat('a');
    @memcpy(too_long[max_key_file_name_bytes - 3 ..], ".key");
    try std.testing.expect(!isKeyFileName(&too_long));
}

test "validateKey trims the ends and refuses empty, inner space and control bytes" {
    try std.testing.expectEqualStrings("vck_abc", try validateKey(" \tvck_abc\r\n"));
    try std.testing.expectError(error.GatewayEndpointKeyFileEmpty, validateKey(" \r\n\t"));
    try std.testing.expectError(error.GatewayEndpointKeyFileMalformed, validateKey("vck abc"));
    try std.testing.expectError(error.GatewayEndpointKeyFileMalformed, validateKey("vck\nabc"));
    try std.testing.expectError(error.GatewayEndpointKeyFileMalformed, validateKey("vck\x7fabc"));
    var at_limit: [max_key_bytes]u8 = @splat('k');
    try std.testing.expectEqual(@as(usize, max_key_bytes), (try validateKey(&at_limit)).len);
    var over: [max_key_bytes + 1]u8 = @splat('k');
    try std.testing.expectError(error.GatewayEndpointKeyFileMalformed, validateKey(&over));
}

test "every failure has its text" {
    try std.testing.expectEqualStrings(text_unavailable, unavailableText());
    const Case = struct { err: LoadError, text: []const u8 };
    for ([_]Case{
        .{ .err = error.GatewayEndpointNotConfigured, .text = text_not_configured },
        .{ .err = error.GatewayEndpointInvalid, .text = text_invalid },
        .{ .err = error.GatewayEndpointBaseUrlInvalid, .text = text_base_url_invalid },
        .{ .err = error.GatewayEndpointKeyFileNameInvalid, .text = text_key_file_name_invalid },
        .{ .err = error.GatewayEndpointKeyFileMissing, .text = text_key_file_missing },
        .{ .err = error.GatewayEndpointKeyFileNotRegular, .text = text_key_file_not_regular },
        .{ .err = error.GatewayEndpointKeyFileNotOwned, .text = text_key_file_not_owned },
        .{ .err = error.GatewayEndpointKeyFileInsecure, .text = text_key_file_insecure },
        .{ .err = error.GatewayEndpointKeyFileLinked, .text = text_key_file_linked },
        .{ .err = error.GatewayEndpointKeyFileTooLarge, .text = text_key_file_too_large },
        .{ .err = error.GatewayEndpointKeyFileEmpty, .text = text_key_file_empty },
        .{ .err = error.GatewayEndpointKeyFileMalformed, .text = text_key_file_malformed },
        .{ .err = error.GatewayEndpointKeyFileUnreadable, .text = text_key_file_unreadable },
        .{ .err = error.GatewayEndpointUnsupported, .text = text_unsupported },
        .{ .err = error.GatewayEndpointOverrideTooLong, .text = text_override_too_long },
    }) |case| {
        try std.testing.expectEqualStrings(case.text, failureText(case.err).?);
    }
    try std.testing.expect(failureText(error.OutOfMemory) == null);
}

test "gateway endpoint settings, keys and addresses decode or are refused on fuzzed bytes" {
    try std.testing.fuzz({}, fuzzDecoders, .{
        .corpus = &(@import("fuzz_seed").slices(.{
            "{\"base_url\":\"http://127.0.0.1:8787\",\"key_file\":\"a.key\"}",
            "{\"base_url\":\"http://127.0.0.1:65535/\",\"key_file\":\"my-gateway.key\"}",
            " vck_key\r\n",
            "http://127.0.0.1:9001/",
        }) ++ @import("fuzz_corpus").gateway_endpoint_settings.*),
    });
}

fn fuzzDecoders(_: void, smith: *std.testing.Smith) anyerror!void {
    var input: [8192]u8 = undefined;
    const bytes = input[0..@intCast(smith.slice(&input))];
    _ = validateKey(bytes) catch {};
    _ = isKeyFileName(bytes);
    _ = gateway_route.parseLoopbackOrigin(bytes);
    _ = gateway_route.resolve("http://127.0.0.1:8787", .{ .base_url = bytes }) catch {};
    _ = gateway_route.resolve(bytes, .{ .chat_url = bytes }) catch {};
    var buf: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    const value = std.json.parseFromSliceLeaky(std.json.Value, fba.allocator(), bytes, .{}) catch return;
    _ = parse(value) catch {};
}
