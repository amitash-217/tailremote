#pragma once

#include <stddef.h>
#include <sys/types.h>

/* Optional TLS for tailhttp (OpenSSL). The cert is a persistent self-signed P-256 cert stored in `dir`. */
void *tailhttp_tls_ctx_create(const char *dir);
void tailhttp_tls_ctx_destroy(void *ctx);
/* Blocking server handshake on a connected socket. Returns SSL* or NULL. Leaves fd non-blocking on success. */
void *tailhttp_tls_accept(void *ctx, int fd);
void tailhttp_tls_free(void *ssl);
/* Non-blocking read: >0 bytes, 0 closed, -1 error (errno=EAGAIN when no data yet). */
ssize_t tailhttp_tls_read(void *ssl, void *buf, size_t len);
/* Blocking-style write of the whole buffer (polls internally). Returns len or -1. */
ssize_t tailhttp_tls_write_all(void *ssl, int fd, const void *buf, size_t len);
