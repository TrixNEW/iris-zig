const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const sanitize_thread = b.option(bool, "sanitize-thread", "Build with ThreadSanitizer") orelse false;
    const mbedtls: Mbedtls = .init(b, target, optimize, sanitize_thread);

    const iris = b.addModule("iris", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .sanitize_thread = sanitize_thread,
    });
    iris.addImport("mbedtls", mbedtls.bindings);
    iris.linkLibrary(mbedtls.library);

    // The C libraries carry their own copy of Mbed TLS with hidden symbols,
    // so libiris.a and libiris.so are self-contained.
    const header = b.addTranslateC(.{ .root_source_file = b.path("include/iris.h"), .target = target, .optimize = optimize });
    var libs: [2]*std.Build.Step.Compile = undefined;
    for (&libs, [_]std.builtin.LinkMode{ .static, .dynamic }) |*lib, linkage| {
        const core = b.createModule(.{
            .root_source_file = b.path("src/root.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = true,
            .sanitize_thread = sanitize_thread,
        });
        core.addImport("mbedtls", mbedtls.bindings);
        const capi = b.createModule(.{
            .root_source_file = b.path("src/c_api.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .pic = true,
            .sanitize_thread = sanitize_thread,
        });
        capi.addImport("iris", core);
        capi.addImport("iris_h", header.createModule());
        mbedtls.addSources(capi, &.{"-fvisibility=hidden"});
        lib.* = b.addLibrary(.{ .name = "iris", .root_module = capi, .linkage = linkage, .version = .{ .major = 0, .minor = 1, .patch = 0 } });
        b.installArtifact(lib.*);
    }
    const static_lib = libs[0];
    b.installFile("include/iris.h", "include/iris.h");

    const test_step = b.step("test", "Run unit, integration and C ABI tests");
    const unit_run = b.addRunArtifact(b.addTest(.{ .root_module = iris }));
    test_step.dependOn(&unit_run.step);
    b.step("unit-test", "Run unit tests").dependOn(&unit_run.step);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/root.zig"),
        .target = target,
        .optimize = optimize,
        .sanitize_thread = sanitize_thread,
    });
    integration.addImport("iris", iris);
    const integration_test = b.addTest(.{ .name = "iris-integration", .root_module = integration });
    const integration_run = b.addRunArtifact(integration_test);
    test_step.dependOn(&integration_run.step);
    // `zig build fuzz -Doptimize=ReleaseSafe --fuzz` explores the fuzz targets
    // with coverage guidance; Debug builds carry no instrumentation.
    const fuzz_step = b.step("fuzz", "Run the tests that hold the fuzz targets");
    fuzz_step.dependOn(&unit_run.step);
    fuzz_step.dependOn(&integration_run.step);

    const c_test = cProgram(b, "c-abi-test", "tests/c/abi_test.c", static_lib, target, optimize, sanitize_thread);
    const c_run = b.addRunArtifact(c_test);
    // Installs the test programs, e.g. to run them under Valgrind.
    const test_bin = b.step("test-bin", "Install test executables to zig-out/bin");
    test_bin.dependOn(&b.addInstallArtifact(integration_test, .{}).step);
    test_bin.dependOn(&b.addInstallArtifact(c_test, .{}).step);
    c_run.expectStdOutEqual("c abi ok\n");
    test_step.dependOn(&c_run.step);
    // The header must stay valid C99 and C++.
    for ([_][]const u8{ "header-c99", "header-cpp" }, [_][]const u8{ "tests/c/header.c", "tests/c/header.cpp" }, [_][]const u8{ "-std=c99", "-std=c++11" }) |name, source, std_flag| {
        const m = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true });
        m.addCSourceFile(.{ .file = b.path(source), .flags = &.{ std_flag, "-pedantic", "-Wall", "-Wextra", "-Werror" } });
        m.addIncludePath(b.path("include"));
        test_step.dependOn(&b.addObject(.{ .name = name, .root_module = m }).step);
    }

    const bench_module = b.createModule(.{
        .root_source_file = b.path("bench/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "iris", .module = iris }},
    });
    const bench = b.addExecutable(.{ .name = "iris-bench", .root_module = bench_module });
    const bench_run = b.addRunArtifact(bench);
    bench_run.addPassthruArgs();
    const bench_step = b.step("bench", "Run benchmarks (use -Doptimize=ReleaseFast; args after --)");
    bench_step.dependOn(&b.addInstallArtifact(bench, .{}).step);
    bench_step.dependOn(&bench_run.step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = bench_module })).step);

    // Needs python3 and the openssl CLI.
    const interop_step = b.step("interop", "Run interop tests against Python ssl (OpenSSL)");
    const interop_peer = cProgram(b, "interop-peer", "tests/interop/peer.c", static_lib, target, optimize, sanitize_thread);
    const interop_run = b.addSystemCommand(&.{"python3"});
    interop_run.addFileArg(b.path("tests/interop/interop.py"));
    interop_run.addArtifactArg(interop_peer);
    interop_run.has_side_effects = true;
    interop_step.dependOn(&interop_run.step);

    const examples_step = b.step("examples", "Build and run the examples");
    const zig_echo = b.addExecutable(.{ .name = "echo-zig", .root_module = b.createModule(.{
        .root_source_file = b.path("examples/echo.zig"),
        .target = target,
        .optimize = optimize,
        .sanitize_thread = sanitize_thread,
        .imports = &.{.{ .name = "iris", .module = iris }},
    }) });
    const c_echo = cProgram(b, "echo-c", "examples/echo.c", static_lib, target, optimize, sanitize_thread);
    for ([_]*std.Build.Step.Compile{ zig_echo, c_echo }) |exe| {
        examples_step.dependOn(&b.addInstallArtifact(exe, .{}).step);
        examples_step.dependOn(&b.addRunArtifact(exe).step);
    }
}

fn cProgram(
    b: *std.Build,
    name: []const u8,
    source: []const u8,
    lib: *std.Build.Step.Compile,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    sanitize_thread: bool,
) *std.Build.Step.Compile {
    const module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true, .sanitize_thread = sanitize_thread });
    module.addCSourceFile(.{ .file = b.path(source), .flags = &.{ "-std=c11", "-Wall", "-Wextra", "-Werror" } });
    module.addIncludePath(b.path("include"));
    module.linkLibrary(lib);
    return b.addExecutable(.{ .name = name, .root_module = module });
}

const Mbedtls = struct {
    upstream: *std.Build.Dependency,
    config: std.Build.LazyPath,
    library: *std.Build.Step.Compile,
    bindings: *std.Build.Module,

    fn init(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.OptimizeMode, sanitize_thread: bool) Mbedtls {
        const upstream = b.dependency("mbedtls", .{});
        const config = b.path("src/tls");
        var m: Mbedtls = .{ .upstream = upstream, .config = config, .library = undefined, .bindings = undefined };
        // Crypto stays optimized in Debug builds so handshakes in tests are not needlessly slow.
        const module = b.createModule(.{
            .target = target,
            .optimize = if (optimize == .debug) .safe else optimize,
            .link_libc = true,
            .sanitize_thread = sanitize_thread,
        });
        m.addSources(module, &.{});
        m.library = b.addLibrary(.{ .name = "mbedtls", .root_module = module, .linkage = .static });

        const translate = b.addTranslateC(.{
            .root_source_file = b.path("src/tls/mbedtls.h"),
            .target = target,
            .optimize = optimize,
        });
        translate.addIncludePath(upstream.path("include"));
        translate.addIncludePath(config);
        translate.defineCMacro("MBEDTLS_CONFIG_FILE", "\"iris_mbedtls_config.h\"");
        m.bindings = translate.createModule();
        return m;
    }

    fn addSources(m: Mbedtls, module: *std.Build.Module, extra_flags: []const []const u8) void {
        const b = m.upstream.builder;
        module.addIncludePath(m.upstream.path("include"));
        module.addIncludePath(m.config);
        module.addCMacro("MBEDTLS_CONFIG_FILE", "\"iris_mbedtls_config.h\"");
        var flags: std.ArrayList([]const u8) = .empty;
        flags.appendSlice(b.allocator, &.{ "-std=c99", "-fno-sanitize=undefined" }) catch @panic("OOM");
        flags.appendSlice(b.allocator, extra_flags) catch @panic("OOM");
        module.addCSourceFiles(.{ .root = m.upstream.path("library"), .files = &mbedtls_sources, .flags = flags.items });
    }
};

/// Every library source; the configuration compiles out what Iris does not use.
const mbedtls_sources = [_][]const u8{
    "aes.c",                        "aesce.c",              "aesni.c",             "aria.c",
    "asn1parse.c",                  "asn1write.c",          "base64.c",            "bignum.c",
    "bignum_core.c",                "bignum_mod.c",         "bignum_mod_raw.c",    "block_cipher.c",
    "camellia.c",                   "ccm.c",                "chacha20.c",          "chachapoly.c",
    "cipher.c",                     "cipher_wrap.c",        "cmac.c",              "constant_time.c",
    "ctr_drbg.c",                   "debug.c",              "des.c",               "dhm.c",
    "ecdh.c",                       "ecdsa.c",              "ecjpake.c",           "ecp.c",
    "ecp_curves.c",                 "ecp_curves_new.c",     "entropy.c",           "entropy_poll.c",
    "error.c",                      "gcm.c",                "hkdf.c",              "hmac_drbg.c",
    "lmots.c",                      "lms.c",                "md.c",                "md5.c",
    "memory_buffer_alloc.c",        "mps_reader.c",         "mps_trace.c",         "net_sockets.c",
    "nist_kw.c",                    "oid.c",                "padlock.c",           "pem.c",
    "pk.c",                         "pk_ecc.c",             "pk_wrap.c",           "pkcs12.c",
    "pkcs5.c",                      "pkcs7.c",              "pkparse.c",           "pkwrite.c",
    "platform.c",                   "platform_util.c",      "poly1305.c",          "psa_crypto.c",
    "psa_crypto_aead.c",            "psa_crypto_cipher.c",  "psa_crypto_client.c", "psa_crypto_driver_wrappers_no_static.c",
    "psa_crypto_ecp.c",             "psa_crypto_ffdh.c",    "psa_crypto_hash.c",   "psa_crypto_mac.c",
    "psa_crypto_pake.c",            "psa_crypto_random.c",  "psa_crypto_rsa.c",    "psa_crypto_se.c",
    "psa_crypto_slot_management.c", "psa_crypto_storage.c", "psa_its_file.c",      "psa_util.c",
    "ripemd160.c",                  "rsa.c",                "rsa_alt_helpers.c",   "sha1.c",
    "sha256.c",                     "sha3.c",               "sha512.c",            "ssl_cache.c",
    "ssl_ciphersuites.c",           "ssl_client.c",         "ssl_cookie.c",        "ssl_debug_helpers_generated.c",
    "ssl_msg.c",                    "ssl_ticket.c",         "ssl_tls.c",           "ssl_tls12_client.c",
    "ssl_tls12_server.c",           "ssl_tls13_client.c",   "ssl_tls13_generic.c", "ssl_tls13_keys.c",
    "ssl_tls13_server.c",           "threading.c",          "timing.c",            "version.c",
    "version_features.c",           "x509.c",               "x509_create.c",       "x509_crl.c",
    "x509_crt.c",                   "x509_csr.c",           "x509write.c",         "x509write_crt.c",
    "x509write_csr.c",
};
