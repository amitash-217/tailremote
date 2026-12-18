#include "tailhttp_tls.h"

#include <errno.h>
#include <fcntl.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static EVP_PKEY *gen_key(void) {
    return EVP_EC_gen("P-256");
}

static X509 *make_cert(EVP_PKEY *key) {
    X509 *x = X509_new();
    if (!x) return NULL;
    X509_set_version(x, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x), (long)time(NULL));
    X509_gmtime_adj(X509_getm_notBefore(x), -86400L);
    X509_gmtime_adj(X509_getm_notAfter(x), 10L * 365 * 86400L);
    X509_set_pubkey(x, key);
    X509_NAME *name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"TailRemote", -1, -1, 0);
    X509_set_issuer_name(x, name);
    X509V3_CTX v3;
    X509V3_set_ctx_nodb(&v3);
    X509V3_set_ctx(&v3, x, x, NULL, NULL, 0);
    X509_EXTENSION *san = X509V3_EXT_conf_nid(NULL, &v3, NID_subject_alt_name, "DNS:tailremote.local,DNS:localhost");
    if (san) {
        X509_add_ext(x, san, -1);
        X509_EXTENSION_free(san);
    }
    if (!X509_sign(x, key, EVP_sha256())) {
        X509_free(x);
        return NULL;
    }
    return x;
}

static int load_or_create(SSL_CTX *ctx, const char *dir) {
    char crt[1024], keyp[1024];
    snprintf(crt, sizeof(crt), "%s/direct-tls.crt", dir);
    snprintf(keyp, sizeof(keyp), "%s/direct-tls.key", dir);
    if (SSL_CTX_use_certificate_chain_file(ctx, crt) == 1 && SSL_CTX_use_PrivateKey_file(ctx, keyp, SSL_FILETYPE_PEM) == 1 &&
        SSL_CTX_check_private_key(ctx) == 1) {
        return 0;
    }
    mkdir(dir, 0700);
    EVP_PKEY *key = gen_key();
    if (!key) return -1;
    X509 *x = make_cert(key);
    if (!x) {
        EVP_PKEY_free(key);
        return -1;
    }
    int rc = -1;
    int fd = open(keyp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    FILE *kf = fd >= 0 ? fdopen(fd, "w") : NULL;
    FILE *cf = fopen(crt, "w");
    if (kf && cf && PEM_write_PrivateKey(kf, key, NULL, NULL, 0, NULL, NULL) == 1 && PEM_write_X509(cf, x) == 1) {
        rc = 0;
    }
    if (kf) fclose(kf);
    else if (fd >= 0) close(fd);
    if (cf) fclose(cf);
    if (rc == 0) {
        rc = (SSL_CTX_use_certificate(ctx, x) == 1 && SSL_CTX_use_PrivateKey(ctx, key) == 1) ? 0 : -1;
    }
    X509_free(x);
    EVP_PKEY_free(key);
    return rc;
}

void *tailhttp_tls_ctx_create(const char *dir) {
    if (!dir || !dir[0]) return NULL;
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (load_or_create(ctx, dir) != 0) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

void tailhttp_tls_ctx_destroy(void *ctx) {
    if (ctx) SSL_CTX_free((SSL_CTX *)ctx);
}

void *tailhttp_tls_accept(void *ctx, int fd) {
    SSL *ssl = SSL_new((SSL_CTX *)ctx);
    if (!ssl) return NULL;
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) != 1) { /* socket still blocking with SO_RCVTIMEO set by caller */
        SSL_free(ssl);
        return NULL;
    }
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    return ssl;
}

void tailhttp_tls_free(void *ssl) {
    if (!ssl) return;
    SSL_shutdown((SSL *)ssl);
    SSL_free((SSL *)ssl);
}

ssize_t tailhttp_tls_read(void *ssl, void *buf, size_t len) {
    int n = SSL_read((SSL *)ssl, buf, (int)(len > 0x7fffffff ? 0x7fffffff : len));
    if (n > 0) return n;
    int err = SSL_get_error((SSL *)ssl, n);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        errno = EAGAIN;
        return -1;
    }
    if (err == SSL_ERROR_ZERO_RETURN) return 0;
    errno = EIO;
    return -1;
}

ssize_t tailhttp_tls_write_all(void *ssl, int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t left = len;
    while (left > 0) {
        int n = SSL_write((SSL *)ssl, p, (int)(left > 0x7fffffff ? 0x7fffffff : left));
        if (n > 0) {
            p += n;
            left -= (size_t)n;
            continue;
        }
        int err = SSL_get_error((SSL *)ssl, n);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            struct pollfd pfd = {.fd = fd, .events = (short)(err == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT)};
            if (poll(&pfd, 1, 30000) <= 0) return -1;
            continue;
        }
        return -1;
    }
    return (ssize_t)len;
}
