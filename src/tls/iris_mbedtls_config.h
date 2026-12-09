/* Mbed TLS configuration for Iris: TLS 1.3 only, mutual certificate
 * authentication, ephemeral (EC)DHE key exchange.
 *
 * Left out on purpose:
 * - TLS 1.2 and older: with no other version compiled in there is nothing to
 *   downgrade to.
 * - Session tickets, PSK and early data (0-RTT): no resumption state and no
 *   replayable application data.
 * - Middlebox compatibility mode: peers are Iris endpoints, not browsers.
 *
 * Randomness comes from the kernel (getrandom) through
 * mbedtls_psa_external_get_random in tls.zig, so no entropy or DRBG modules
 * are needed. */

#define MBEDTLS_HAVE_ASM
#define MBEDTLS_HAVE_TIME
/* Certificate validity periods are only checked with calendar time. */
#define MBEDTLS_HAVE_TIME_DATE
#define MBEDTLS_DEPRECATED_REMOVED
#define MBEDTLS_PLATFORM_C
/* The PSA key store is process-global and loops may run on several threads. */
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_PTHREAD

#define MBEDTLS_PSA_CRYPTO_C
#define MBEDTLS_USE_PSA_CRYPTO
#define MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG
/* Every TLS 1.3 connection holds its traffic keys in the key store, so the
 * default fixed slot count would cap concurrent connections. */
#define MBEDTLS_PSA_KEY_STORE_DYNAMIC

#define MBEDTLS_AES_C
#define MBEDTLS_AESNI_C
#define MBEDTLS_AESCE_C
#define MBEDTLS_GCM_C
#define MBEDTLS_CHACHA20_C
#define MBEDTLS_POLY1305_C
#define MBEDTLS_CHACHAPOLY_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_MD_C
#define MBEDTLS_SHA224_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA384_C
#define MBEDTLS_SHA512_C
#define MBEDTLS_HKDF_C

#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_DP_SECP384R1_ENABLED
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_PKCS1_V21

#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_BASE64_C
#define MBEDTLS_OID_C
#define MBEDTLS_PEM_PARSE_C
#define MBEDTLS_PEM_WRITE_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_PK_WRITE_C
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
/* Only used by the test suite to mint certificates at run time; the linker
 * drops it from programs that never call it. */
#define MBEDTLS_X509_CREATE_C
#define MBEDTLS_X509_CRT_WRITE_C

#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_SRV_C
#define MBEDTLS_SSL_PROTO_TLS1_3
#define MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ENABLED
#define MBEDTLS_SSL_KEEP_PEER_CERTIFICATE
#define MBEDTLS_SSL_SERVER_NAME_INDICATION
#define MBEDTLS_SSL_ALL_ALERT_MESSAGES
/* Default 16 KiB records: a smaller limit would need record_size_limit
 * negotiation to interoperate with other TLS stacks. */
