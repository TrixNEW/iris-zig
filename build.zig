const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const sanitize_thread = b.option(bool, "sanitize-thread", "Build with ThreadSanitizer") orelse false;

    const mbedtls = buildMbedtls(b, target, optimize, sanitize_thread);
    const iris = b.addModule("iris", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .sanitize_thread = sanitize_thread,
    });
    iris.addImport("mbedtls", mbedtls.bindings);
    iris.linkLibrary(mbedtls.library);

    const test_step = b.step("test", "Run unit and integration tests");
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = iris })).step);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/root.zig"),
        .target = target,
        .optimize = optimize,
        .sanitize_thread = sanitize_thread,
    });
    integration.addImport("iris", iris);
    const integration_tests = b.addRunArtifact(b.addTest(.{ .root_module = integration }));
    test_step.dependOn(&integration_tests.step);
}

const Mbedtls = struct {
    library: *std.Build.Step.Compile,
    bindings: *std.Build.Module,
};

fn buildMbedtls(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    sanitize_thread: bool,
) Mbedtls {
    const upstream = b.dependency("mbedtls", .{});
    const config = b.path("src/tls");
    // Crypto stays optimized in Debug builds so handshakes in tests are not needlessly slow.
    const module = b.createModule(.{
        .target = target,
        .optimize = if (optimize == .debug) .safe else optimize,
        .link_libc = true,
        .sanitize_thread = sanitize_thread,
    });
    module.addIncludePath(upstream.path("include"));
    module.addIncludePath(config);
    module.addCMacro("MBEDTLS_CONFIG_FILE", "\"iris_mbedtls_config.h\"");
    module.addCSourceFiles(.{
        .root = upstream.path("library"),
        .files = &mbedtls_sources,
        .flags = &.{ "-std=c99", "-fno-sanitize=undefined" },
    });
    const library = b.addLibrary(.{ .name = "mbedtls", .root_module = module, .linkage = .static });

    const translate = b.addTranslateC(.{
        .root_source_file = b.path("src/tls/mbedtls.h"),
        .target = target,
        .optimize = optimize,
    });
    translate.addIncludePath(upstream.path("include"));
    translate.addIncludePath(config);
    translate.defineCMacro("MBEDTLS_CONFIG_FILE", "\"iris_mbedtls_config.h\"");
    return .{ .library = library, .bindings = translate.createModule() };
}

/// Every library source; the configuration compiles out what Iris does not use.
const mbedtls_sources = [_][]const u8{
    "aes.c",                                  "aesce.c",                     "aesni.c",              "aria.c",
    "asn1parse.c",                            "asn1write.c",                 "base64.c",             "bignum.c",
    "bignum_core.c",                          "bignum_mod.c",                "bignum_mod_raw.c",     "block_cipher.c",
    "camellia.c",                             "ccm.c",                       "chacha20.c",           "chachapoly.c",
    "cipher.c",                               "cipher_wrap.c",               "cmac.c",               "constant_time.c",
    "ctr_drbg.c",                             "debug.c",                     "des.c",                "dhm.c",
    "ecdh.c",                                 "ecdsa.c",                     "ecjpake.c",            "ecp.c",
    "ecp_curves.c",                           "ecp_curves_new.c",            "entropy.c",            "entropy_poll.c",
    "error.c",                                "gcm.c",                       "hkdf.c",               "hmac_drbg.c",
    "lmots.c",                                "lms.c",                       "md.c",                 "md5.c",
    "memory_buffer_alloc.c",                  "mps_reader.c",                "mps_trace.c",          "net_sockets.c",
    "nist_kw.c",                              "oid.c",                       "padlock.c",            "pem.c",
    "pk.c",                                   "pk_ecc.c",                    "pk_wrap.c",            "pkcs12.c",
    "pkcs5.c",                                "pkcs7.c",                     "pkparse.c",            "pkwrite.c",
    "platform.c",                             "platform_util.c",             "poly1305.c",           "psa_crypto.c",
    "psa_crypto_aead.c",                      "psa_crypto_cipher.c",         "psa_crypto_client.c",  "psa_crypto_driver_wrappers_no_static.c",
    "psa_crypto_ecp.c",                       "psa_crypto_ffdh.c",           "psa_crypto_hash.c",    "psa_crypto_mac.c",
    "psa_crypto_pake.c",                      "psa_crypto_random.c",         "psa_crypto_rsa.c",     "psa_crypto_se.c",
    "psa_crypto_slot_management.c",           "psa_crypto_storage.c",        "psa_its_file.c",       "psa_util.c",
    "ripemd160.c",                            "rsa.c",                       "rsa_alt_helpers.c",    "sha1.c",
    "sha256.c",                               "sha3.c",                      "sha512.c",             "ssl_cache.c",
    "ssl_ciphersuites.c",                     "ssl_client.c",                "ssl_cookie.c",         "ssl_debug_helpers_generated.c",
    "ssl_msg.c",                              "ssl_ticket.c",                "ssl_tls.c",            "ssl_tls12_client.c",
    "ssl_tls12_server.c",                     "ssl_tls13_client.c",          "ssl_tls13_generic.c",  "ssl_tls13_keys.c",
    "ssl_tls13_server.c",                     "threading.c",                 "timing.c",             "version.c",
    "version_features.c",                     "x509.c",                      "x509_create.c",        "x509_crl.c",
    "x509_crt.c",                             "x509_csr.c",                  "x509write.c",          "x509write_crt.c",
    "x509write_csr.c",
};
