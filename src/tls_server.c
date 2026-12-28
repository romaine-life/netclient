// house: counter
// The server's end of a TLS stream, for ix/serve: mbedTLS's server on a platform_stream, TLS 1.3 alone. It
// is an ordinary https server's (options.anybody), or one that a single named client may ask (the AKS
// gateway; kb ix-takes-no-anonymous-calls), with a certificate asked of it in the handshake. That one is
// let in only with one that the one CA given signed itself, that is in date, for a client, and names the
// one client given. Anything else ends in the handshake, before a byte of the client's own is read or any
// of ours is written. No session is kept or resumed, so every connection shows its certificate.
//
// Also the certificate a server shows: a key of its own and a certificate it signs itself, which the
// client pins, so no CA but the two ends' own is trusted anywhere between them.
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT
#include "tls_internal.h"
#undef MBEDTLS_THREADING_C
#undef MBEDTLS_THREADING_ALT

#include <base/dates.h>
#include <mbedtls/oid.h>
#include <mbedtls/platform_util.h>
#include <psa/crypto.h>
#include <string.h>

struct netclient_tls_server {
    mbedtls_ssl_config config;
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
    mbedtls_x509_crt client_ca;
    struct buf client_name;
};

// Whether crt names name: a DNS name among its subject alternative names, byte for byte. A pattern
// (*.example) names nobody, and the subject's common name isn't looked at.
static bool server_names(const mbedtls_x509_crt *crt, str name) {
    if (!mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_SUBJECT_ALT_NAME)) {
        return false;
    }
    for (const mbedtls_x509_sequence *at = &crt->subject_alt_names; at != nullptr; at = at->next) {
        unsigned kind = (unsigned)at->buf.tag & (unsigned)MBEDTLS_ASN1_TAG_VALUE_MASK;
        if (kind == (unsigned)MBEDTLS_X509_SAN_DNS_NAME && at->buf.p != nullptr && at->buf.len == name.len &&
            memcmp(at->buf.p, name.ptr, name.len) == 0) {
            return true;
        }
    }
    return false;
}

// mbedTLS asks this of each certificate of the client's chain, its own (depth 0) last, with what it
// found wrong in *flags. It only ever adds to them.
static int server_verify(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    struct netclient_tls *s = ctx;
    if (depth > 1) {
        // The CA signs its clients itself: a certificate between them isn't one of ours.
        *flags |= (uint32_t)MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    }
    if (depth > 0) {
        return 0;
    }
    if (!mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_EXTENDED_KEY_USAGE) ||
        mbedtls_x509_crt_check_extended_key_usage(crt, MBEDTLS_OID_CLIENT_AUTH,
                                                  MBEDTLS_OID_SIZE(MBEDTLS_OID_CLIENT_AUTH)) != 0) {
        *flags |= (uint32_t)MBEDTLS_X509_BADCERT_EXT_KEY_USAGE;
    }
    if (!server_names(crt, buf_str(&s->server->client_name))) {
        *flags |= (uint32_t)MBEDTLS_X509_BADCERT_CN_MISMATCH;
    }
    return 0;
}

// The one certificate in pem into out: more than one, or one that doesn't read, fails.
STATUS static enum status server_certificate(str pem, str whose, mbedtls_x509_crt *out, struct error *err) {
    if (netclient_tls_parse(out, pem) != 0 || out->raw.p == nullptr) {
        error_set(err, "%.*s didn't read", NETCLIENT_S(whose));
        return status_failed;
    }
    if (out->next != nullptr) {
        error_set(err, "%.*s: one certificate is wanted, and there are more", NETCLIENT_S(whose));
        return status_failed;
    }
    return status_ok;
}

STATUS static enum status server_setup(struct netclient_tls_server *v, const struct netclient_tls_server_options *o,
                                       struct error *err) {
    if (o->anybody && (o->client_name.len > 0 || o->client_ca_pem.len > 0)) {
        error_set(err, "a client is named where anybody may ask");
        return status_failed;
    }
    if (!o->anybody && o->client_name.len == 0) {
        error_set(err, "no client is named");
        return status_failed;
    }
    buf_put(&v->client_name, o->client_name);
    if (netclient_tls_parse(&v->cert, o->cert_pem) != 0 || v->cert.raw.p == nullptr) {
        error_set(err, "the server's certificate didn't read");
        return status_failed;
    }
    if (!o->anybody && server_certificate(o->client_ca_pem, STR("the client's CA"), &v->client_ca, err) != status_ok) {
        return status_failed;
    }
    if (!o->anybody && mbedtls_x509_crt_get_ca_istrue(&v->client_ca) != 1) {
        error_set(err, "the client's CA isn't a CA's certificate");
        return status_failed;
    }
    if (netclient_tls_parse_key(&v->key, o->key_pem) != 0 || mbedtls_pk_check_pair(&v->cert.pk, &v->key) != 0) {
        error_set(err, "the server's key didn't read, or isn't its certificate's");
        return status_failed;
    }
    int r = mbedtls_ssl_config_defaults(&v->config, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT);
    if (r == 0) {
        r = mbedtls_ssl_conf_own_cert(&v->config, &v->cert, &v->key);
    }
    if (r != 0) {
        error_set(err, "TLS's settings were refused: mbedTLS said -0x%04x", netclient_tls_code(r));
        return status_failed;
    }
    mbedtls_ssl_conf_min_tls_version(&v->config, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&v->config, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_tls13_key_exchange_modes(&v->config, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL);
    if (o->anybody) {
        mbedtls_ssl_conf_authmode(&v->config, MBEDTLS_SSL_VERIFY_NONE);
    } else {
        mbedtls_ssl_conf_authmode(&v->config, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&v->config, &v->client_ca, nullptr);
    }
    return status_ok;
}

enum status netclient_tls_server_new(const struct netclient_tls_server_options *o, struct netclient_tls_server **out,
                                     struct error *err) {
    *out = nullptr;
    if (netclient_crypto_start(err) != status_ok) {
        return status_failed;
    }
    struct netclient_tls_server *v = ALLOC_ZEROED(alloc_heap(), struct netclient_tls_server, 1);
    mbedtls_ssl_config_init(&v->config);
    mbedtls_x509_crt_init(&v->cert);
    mbedtls_pk_init(&v->key);
    mbedtls_x509_crt_init(&v->client_ca);
    buf_init(&v->client_name, alloc_heap());
    if (server_setup(v, o, err) != status_ok) {
        netclient_tls_server_free(v);
        return status_failed;
    }
    *out = v;
    return status_ok;
}

void netclient_tls_server_free(struct netclient_tls_server *v) {
    if (v == nullptr) {
        return;
    }
    mbedtls_ssl_config_free(&v->config);
    mbedtls_x509_crt_free(&v->cert);
    mbedtls_pk_free(&v->key);
    mbedtls_x509_crt_free(&v->client_ca);
    buf_drop(&v->client_name);
    ALLOC_DROP(alloc_heap(), v, 1);
}

enum status netclient_tls_certificate_ends(str pem, int64_t *ends, struct error *err) {
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    enum status st = netclient_crypto_start(err);
    if (st == status_ok && (netclient_tls_parse(&crt, pem) != 0 || crt.raw.p == nullptr)) {
        error_set(err, "the certificate didn't read");
        st = status_failed;
    }
    if (st == status_ok) {
        const mbedtls_x509_time *t = &crt.valid_to;
        *ends = date_days(t->year, t->mon, t->day) * 86'400 + (int64_t)t->hour * 3'600 + (int64_t)t->min * 60 + t->sec;
    }
    mbedtls_x509_crt_free(&crt);
    return st;
}

// --- A client's connection ---------------------------------------------------------------------------

enum status netclient_tls_accept(struct platform_stream stream, const struct netclient_tls_server *server,
                                 struct netclient_tls **out, struct error *err) {
    *out = nullptr;
    struct netclient_tls *s = ALLOC_ZEROED(alloc_heap(), struct netclient_tls, 1);
    s->server = server;
    mbedtls_ssl_init(&s->ssl);
    int r = mbedtls_ssl_setup(&s->ssl, &server->config);
    if (r != 0) {
        error_set(err, "TLS couldn't start: mbedTLS said -0x%04x", netclient_tls_code(r));
        netclient_tls_free(s);
        return status_failed;
    }
    if (server->client_name.len > 0) {
        mbedtls_ssl_set_verify(&s->ssl, server_verify, s);
    }
    netclient_tls_attach(s, stream);
    *out = s;
    return status_ok;
}

// Why the client's certificate was refused, from mbedTLS's flags: the first that says most.
static void server_refusal(const struct netclient_tls *s, uint32_t flags, struct error *err) {
    str name = buf_str(&s->server->client_name);
    if ((flags & (uint32_t)MBEDTLS_X509_BADCERT_NOT_TRUSTED) != 0) {
        error_set(err, "its certificate isn't from the CA trusted here");
    } else if ((flags & (uint32_t)MBEDTLS_X509_BADCERT_EXPIRED) != 0) {
        error_set(err, "its certificate has expired");
    } else if ((flags & (uint32_t)MBEDTLS_X509_BADCERT_FUTURE) != 0) {
        error_set(err, "its certificate isn't valid yet");
    } else if ((flags & (uint32_t)MBEDTLS_X509_BADCERT_CN_MISMATCH) != 0) {
        error_set(err, "its certificate doesn't name %.*s", NETCLIENT_S(name));
    } else if ((flags & ((uint32_t)MBEDTLS_X509_BADCERT_EXT_KEY_USAGE | (uint32_t)MBEDTLS_X509_BADCERT_KEY_USAGE)) != 0) {
        error_set(err, "its certificate isn't for a client");
    } else {
        error_set(err, "its certificate was refused (mbedTLS flags 0x%lx)", (unsigned long)flags);
    }
}

// Why mbedTLS's r ended the handshake, in *why and err: the client is "it".
static void server_failed(const struct netclient_tls *s, int r, enum netclient_tls_failure *why, struct error *err) {
    if (s->io_failed) {
        *why = s->io_why;
        if (s->io_why == netclient_tls_timed_out) {
            error_set(err, "it didn't finish the TLS handshake in time");
        } else {
            *err = s->io_err;
        }
        return;
    }
    *why = netclient_tls_handshake;
    uint32_t flags = mbedtls_ssl_get_verify_result(&s->ssl);
    if (r == MBEDTLS_ERR_SSL_CONN_EOF) {
        *why = netclient_tls_dropped;
        error_set(err, "it closed the connection during the TLS handshake");
    } else if (r == MBEDTLS_ERR_SSL_NO_CLIENT_CERTIFICATE) {
        *why = netclient_tls_certificate;
        error_set(err, "it showed no certificate");
    } else if ((r == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED || r == MBEDTLS_ERR_SSL_BAD_CERTIFICATE) && flags != 0 &&
               flags != UINT32_MAX) {
        *why = netclient_tls_certificate;
        server_refusal(s, flags, err);
    } else if (r == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE) {
        error_set(err, "it ended TLS with an alert");
    } else {
        error_set(err, "it didn't speak TLS 1.3 as it should: mbedTLS said -0x%04x", netclient_tls_code(r));
    }
}

enum status netclient_tls_let_in(struct netclient_tls *s, uint64_t ms, enum netclient_tls_failure *why,
                                 struct error *err) {
    if (s->open) {
        return status_ok;
    }
    if (s->broken) {
        *why = netclient_tls_handshake;
        error_set(err, "the TLS handshake has failed already");
        return status_failed;
    }
    netclient_tls_begin(s, ms);
    int r = 0;
    do {
        r = mbedtls_ssl_handshake(&s->ssl);
    } while (!s->io_failed && (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE));
    if (r == 0) {
        s->open = true;
        return status_ok;
    }
    server_failed(s, r, why, err);
    // A wait that ran out may be waited again; nothing else goes on.
    s->broken = s->broken || *why != netclient_tls_timed_out;
    return status_failed;
}

// --- The certificate a server shows ------------------------------------------------------------------

// A new P-256 key in pk. False when none could be made.
static bool identity_key(mbedtls_pk_context *pk) {
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attrs, 256);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_COPY | PSA_KEY_USAGE_SIGN_HASH |
                                        PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attrs, PSA_ALG_ECDSA(PSA_ALG_ANY_HASH));
    psa_key_id_t key = 0;
    if (psa_generate_key(&attrs, &key) != PSA_SUCCESS) {
        return false;
    }
    int r = mbedtls_pk_copy_from_psa(key, pk);
    (void)psa_destroy_key(key);
    return r == 0;
}

// The certificate of key for the DNS name, signed by itself, into out (PEM). mbedTLS's answer.
static int identity_certificate(mbedtls_pk_context *key, const char *name, size_t name_len, unsigned char *out,
                                size_t cap) {
    struct buf subject;
    buf_init(&subject, alloc_heap());
    buf_put(&subject, STR("CN="));
    buf_put(&subject, (str){name, name_len});
    buf_put_byte(&subject, '\0');
    mbedtls_x509write_cert w;
    mbedtls_x509write_crt_init(&w);
    mbedtls_x509write_crt_set_version(&w, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&w, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&w, key);
    mbedtls_x509write_crt_set_issuer_key(&w, key);
    unsigned char serial[16];
    int r = psa_generate_random(serial, sizeof serial) == PSA_SUCCESS ? 0 : MBEDTLS_ERR_X509_ALLOC_FAILED;
    serial[0] = (unsigned char)((serial[0] & 0x3fU) | 0x40U); // positive, and all 16 bytes of it
    mbedtls_x509_san_list san = {.node = {.type = MBEDTLS_X509_SAN_DNS_NAME}};
    san.node.san.unstructured_name.tag = MBEDTLS_ASN1_IA5_STRING;
    san.node.san.unstructured_name.p = (unsigned char *)name;
    san.node.san.unstructured_name.len = name_len;
    static char server_auth[] = MBEDTLS_OID_SERVER_AUTH;
    mbedtls_asn1_sequence usage = {};
    usage.buf.tag = MBEDTLS_ASN1_OID;
    usage.buf.p = (unsigned char *)server_auth;
    usage.buf.len = MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH);
    if (r == 0) {
        r = mbedtls_x509write_crt_set_serial_raw(&w, serial, sizeof serial);
    }
    if (r == 0) {
        r = mbedtls_x509write_crt_set_subject_name(&w, subject.ptr);
    }
    if (r == 0) {
        r = mbedtls_x509write_crt_set_issuer_name(&w, subject.ptr);
    }
    // The client trusts this one certificate, so a date would only end it one day unseen.
    if (r == 0) {
        r = mbedtls_x509write_crt_set_validity(&w, "20260101000000", "21260101000000");
    }
    // A trust anchor is a CA to every TLS library, so it says it is one.
    if (r == 0) {
        r = mbedtls_x509write_crt_set_basic_constraints(&w, 1, 0);
    }
    if (r == 0) {
        r = mbedtls_x509write_crt_set_subject_key_identifier(&w);
    }
    if (r == 0) {
        r = mbedtls_x509write_crt_set_subject_alternative_name(&w, &san);
    }
    if (r == 0) {
        r = mbedtls_x509write_crt_set_ext_key_usage(&w, &usage);
    }
    if (r == 0) {
        r = mbedtls_x509write_crt_pem(&w, out, cap);
    }
    mbedtls_x509write_crt_free(&w);
    buf_drop(&subject);
    return r;
}

enum status netclient_tls_identity_new(str name, struct buf *cert_pem, struct buf *key_pem, struct error *err) {
    for (size_t i = 0; i < name.len; i++) {
        char c = name.ptr[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')) {
            error_set(err, "a server's name is lower-case letters, digits, '-' and '.'");
            return status_failed;
        }
    }
    if (name.len == 0 || name.len > 64) {
        error_set(err, "a server's name is 1 to 64 characters");
        return status_failed;
    }
    if (netclient_crypto_start(err) != status_ok) {
        return status_failed;
    }
    mbedtls_pk_context key;
    mbedtls_pk_init(&key);
    unsigned char cert_text[2048] = {};
    unsigned char key_text[512] = {};
    bool ok = identity_key(&key) && identity_certificate(&key, name.ptr, name.len, cert_text, sizeof cert_text) == 0 &&
              mbedtls_pk_write_key_pem(&key, key_text, sizeof key_text) == 0;
    if (ok) {
        buf_put(cert_pem, str_from((const char *)cert_text));
        buf_put(key_pem, str_from((const char *)key_text));
    } else {
        error_set(err, "a key and certificate for %.*s couldn't be made", NETCLIENT_S(name));
    }
    mbedtls_platform_zeroize(key_text, sizeof key_text);
    mbedtls_pk_free(&key);
    return ok ? status_ok : status_failed;
}
