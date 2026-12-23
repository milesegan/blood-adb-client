#if defined(__linux__)
#define _GNU_SOURCE
#endif

/* Direct wireless-debugging STLS upgrade using an installed OpenSSL library.
 * The direct ADB protocol runs in Blood over the plaintext side of a socketpair. */
#include <stdint.h>
#include <stddef.h>

#if !defined(_WIN32)
/* The OpenSSL objects are opaque; only their stable public C ABI is used. */
typedef struct ssl_method_st SSL_METHOD;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;
typedef struct evp_pkey_st EVP_PKEY;
typedef struct x509_st X509;
typedef struct asn1_string_st ASN1_INTEGER;
typedef struct asn1_string_st ASN1_TIME;
typedef struct X509_name_st X509_NAME;
typedef struct evp_md_st EVP_MD;
typedef struct bignum_st BIGNUM;
typedef struct bignum_ctx BN_CTX;
typedef struct x509_store_ctx_st X509_STORE_CTX;
typedef int (*SSL_verify_cb)(int, X509_STORE_CTX *);
#define SSL_FILETYPE_PEM 1
#define SSL_VERIFY_NONE 0
#define MBSTRING_ASC 0x1001
#define SSL_ERROR_WANT_READ 2
#define SSL_ERROR_WANT_WRITE 3
#define HAS_OPENSSL 1
#endif

#ifndef HAS_OPENSSL
int32_t blood_adb_tls_upgrade(int32_t socket, const uint8_t *key, size_t length) {
    (void)socket; (void)key; (void)length;
    return -1100;
}
int32_t blood_adb_android_public_key(const uint8_t *key, size_t length, uint8_t *out, size_t capacity) {
    (void)key; (void)length; (void)out; (void)capacity;
    return -1100;
}
#else
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#ifdef __APPLE__
#include <sys/event.h>
#endif
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

struct tls_api {
    void *library;
    const SSL_METHOD *(*TLS_client_method)(void);
    SSL_CTX *(*SSL_CTX_new)(const SSL_METHOD *);
    void (*SSL_CTX_free)(SSL_CTX *);
    int (*SSL_CTX_use_PrivateKey_file)(SSL_CTX *, const char *, int);
    EVP_PKEY *(*SSL_CTX_get0_privatekey)(const SSL_CTX *);
    int (*SSL_CTX_use_certificate)(SSL_CTX *, X509 *);
    int (*SSL_CTX_check_private_key)(const SSL_CTX *);
    void (*SSL_CTX_set_verify)(SSL_CTX *, int, SSL_verify_cb);
    void (*SSL_CTX_set_client_cert_cb)(SSL_CTX *, int (*)(SSL *, X509 **, EVP_PKEY **));
    X509 *(*SSL_get_certificate)(const SSL *);
    EVP_PKEY *(*SSL_get_privatekey)(const SSL *);
    int (*X509_up_ref)(X509 *);
    int (*EVP_PKEY_up_ref)(EVP_PKEY *);
    SSL *(*SSL_new)(SSL_CTX *);
    void (*SSL_free)(SSL *);
    int (*SSL_set_fd)(SSL *, int);
    int (*SSL_connect)(SSL *);
    int (*SSL_read)(SSL *, void *, int);
    int (*SSL_write)(SSL *, const void *, int);
    int (*SSL_pending)(const SSL *);
    int (*SSL_get_error)(const SSL *, int);
    X509 *(*X509_new)(void);
    void (*X509_free)(X509 *);
    int (*X509_set_version)(X509 *, long);
    ASN1_INTEGER *(*X509_get_serialNumber)(X509 *);
    int (*ASN1_INTEGER_set)(ASN1_INTEGER *, long);
    ASN1_TIME *(*X509_getm_notBefore)(const X509 *);
    ASN1_TIME *(*X509_getm_notAfter)(const X509 *);
    ASN1_TIME *(*X509_gmtime_adj)(ASN1_TIME *, long);
    int (*X509_set_pubkey)(X509 *, EVP_PKEY *);
    X509_NAME *(*X509_get_subject_name)(const X509 *);
    int (*X509_NAME_add_entry_by_txt)(X509_NAME *, const char *, int, const unsigned char *, int, int, int);
    int (*X509_set_issuer_name)(X509 *, const X509_NAME *);
    int (*X509_sign)(X509 *, EVP_PKEY *, const EVP_MD *);
    const EVP_MD *(*EVP_sha256)(void);
    int (*EVP_PKEY_get_bn_param)(const EVP_PKEY *, const char *, BIGNUM **);
    int (*BN_num_bits)(const BIGNUM *);
    unsigned long (*BN_get_word)(const BIGNUM *);
    int (*BN_bn2lebinpad)(const BIGNUM *, unsigned char *, int);
    BIGNUM *(*BN_new)(void);
    void (*BN_free)(BIGNUM *);
    int (*BN_set_bit)(BIGNUM *, int);
    int (*BN_nnmod)(BIGNUM *, const BIGNUM *, const BIGNUM *, BN_CTX *);
    BN_CTX *(*BN_CTX_new)(void);
    void (*BN_CTX_free)(BN_CTX *);
};

static int load_tls(struct tls_api *a) {
    // OpenSSL installs thread-local cleanup callbacks that may outlive this handle.
    const int flags = RTLD_NOW | RTLD_LOCAL | RTLD_NODELETE;
    const char *path = getenv("ADBC_LIBSSL_PATH");
    if (path && *path) a->library = dlopen(path, flags);
    const char *names[] = { "/opt/homebrew/lib/libssl.dylib", "/usr/local/lib/libssl.dylib", "libssl.so.3", "libssl.so.4", "libssl.4.dylib", "libssl.3.dylib" };
    for (size_t i = 0; !a->library && i < sizeof(names) / sizeof(names[0]); ++i) a->library = dlopen(names[i], flags);
    if (!a->library) return -1100;
#define LOAD(name) do { *(void **)(&a->name) = dlsym(a->library, #name); if (!a->name) goto missing; } while (0)
    LOAD(TLS_client_method); LOAD(SSL_CTX_new); LOAD(SSL_CTX_free); LOAD(SSL_CTX_use_PrivateKey_file);
    LOAD(SSL_CTX_get0_privatekey); LOAD(SSL_CTX_use_certificate); LOAD(SSL_CTX_check_private_key);
    LOAD(SSL_CTX_set_verify); LOAD(SSL_CTX_set_client_cert_cb); LOAD(SSL_get_certificate); LOAD(SSL_get_privatekey);
    LOAD(X509_up_ref); LOAD(EVP_PKEY_up_ref); LOAD(SSL_new); LOAD(SSL_free); LOAD(SSL_set_fd); LOAD(SSL_connect);
    LOAD(SSL_read); LOAD(SSL_write); LOAD(SSL_pending); LOAD(SSL_get_error);
    LOAD(X509_new); LOAD(X509_free); LOAD(X509_set_version); LOAD(X509_get_serialNumber);
    LOAD(ASN1_INTEGER_set); LOAD(X509_getm_notBefore); LOAD(X509_getm_notAfter); LOAD(X509_gmtime_adj);
    LOAD(X509_set_pubkey); LOAD(X509_get_subject_name); LOAD(X509_NAME_add_entry_by_txt);
    LOAD(X509_set_issuer_name); LOAD(X509_sign); LOAD(EVP_sha256);
    LOAD(EVP_PKEY_get_bn_param); LOAD(BN_num_bits); LOAD(BN_get_word); LOAD(BN_bn2lebinpad);
    LOAD(BN_new); LOAD(BN_free); LOAD(BN_set_bit); LOAD(BN_nnmod); LOAD(BN_CTX_new); LOAD(BN_CTX_free);
#undef LOAD
    return 0;
missing:
    dlclose(a->library);
    a->library = NULL;
    return -1100;
}

/* adbd requests the locally generated identity, which may have no CA chain. */
static _Thread_local struct tls_api *handshake_api;
static int choose_client_cert(SSL *ssl, X509 **cert, EVP_PKEY **key) {
    struct tls_api *a = handshake_api;
    if (!a) return 0;
    X509 *identity = a->SSL_get_certificate(ssl);
    EVP_PKEY *private_key = a->SSL_get_privatekey(ssl);
    if (!identity || !private_key || !a->X509_up_ref(identity)) return 0;
    if (!a->EVP_PKEY_up_ref(private_key)) { a->X509_free(identity); return 0; }
    *cert = identity;
    *key = private_key;
    return 1;
}

static int configure_identity(struct tls_api *a, SSL_CTX *context, const char *key_path) {
    if (a->SSL_CTX_use_PrivateKey_file(context, key_path, SSL_FILETYPE_PEM) != 1) return -1;
    EVP_PKEY *key = a->SSL_CTX_get0_privatekey(context);
    X509 *cert = a->X509_new();
    if (!cert || !key) { if (cert) a->X509_free(cert); return -1; }
    int ok = a->X509_set_version(cert, 2) == 1 &&
        a->ASN1_INTEGER_set(a->X509_get_serialNumber(cert), 1) == 1 &&
        a->X509_gmtime_adj(a->X509_getm_notBefore(cert), -60) != NULL &&
        a->X509_gmtime_adj(a->X509_getm_notAfter(cert), 86400L * 365) != NULL &&
        a->X509_set_pubkey(cert, key) == 1;
    X509_NAME *name = a->X509_get_subject_name(cert);
    if (ok) ok = name && a->X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        (const unsigned char *)"adb.client", -1, -1, 0) == 1 &&
        a->X509_set_issuer_name(cert, name) == 1 && a->X509_sign(cert, key, a->EVP_sha256()) > 0 &&
        a->SSL_CTX_use_certificate(context, cert) == 1 && a->SSL_CTX_check_private_key(context) == 1;
    a->X509_free(cert);
    return ok ? 0 : -1;
}

static void le32(uint8_t *out, uint32_t value) {
    for (int i = 0; i < 4; ++i) out[i] = (uint8_t)(value >> (8 * i));
}

/* Android's wire-format RSAPublicKey: 64 words, -1/N[0] mod 2^32,
 * the modulus, R^2 mod N, and the public exponent. */
int32_t blood_adb_android_public_key(const uint8_t *key, size_t length, uint8_t *out, size_t capacity) {
    if (!length || length > 4096 || memchr(key, 0, length) || capacity < 524) return -1101;
    char path[4097];
    memcpy(path, key, length); path[length] = 0;
    struct tls_api a = {0};
    int rc = load_tls(&a);
    if (rc) return rc;
    SSL_CTX *context = a.SSL_CTX_new(a.TLS_client_method());
    BIGNUM *n = NULL, *e = NULL, *r = NULL, *rr = NULL;
    BN_CTX *bn = NULL;
    rc = -1101;
    if (!context || a.SSL_CTX_use_PrivateKey_file(context, path, SSL_FILETYPE_PEM) != 1) goto done;
    EVP_PKEY *pkey = a.SSL_CTX_get0_privatekey(context);
    if (!pkey || !a.EVP_PKEY_get_bn_param(pkey, "n", &n) || !a.EVP_PKEY_get_bn_param(pkey, "e", &e)) goto done;
    if (a.BN_num_bits(n) != 2048 || a.BN_num_bits(e) > 32 || a.BN_bn2lebinpad(n, out + 8, 256) != 256) goto done;
    uint32_t n0 = (uint32_t)out[8] | ((uint32_t)out[9] << 8) | ((uint32_t)out[10] << 16) | ((uint32_t)out[11] << 24);
    if (!(n0 & 1)) goto done;
    uint32_t inverse = 1;
    for (int i = 0; i < 5; ++i) inverse *= 2u - n0 * inverse;
    r = a.BN_new(); rr = a.BN_new(); bn = a.BN_CTX_new();
    if (!r || !rr || !bn || !a.BN_set_bit(r, 4096) || !a.BN_nnmod(rr, r, n, bn) || a.BN_bn2lebinpad(rr, out + 264, 256) != 256) goto done;
    le32(out, 64); le32(out + 4, 0u - inverse); le32(out + 520, (uint32_t)a.BN_get_word(e));
    rc = 524;
done:
    if (n) a.BN_free(n); if (e) a.BN_free(e);
    if (r) a.BN_free(r); if (rr) a.BN_free(rr);
    if (bn) a.BN_CTX_free(bn);
    if (context) a.SSL_CTX_free(context);
    dlclose(a.library);
    return rc;
}

struct tls_bridge {
    struct tls_api api;
    SSL_CTX *context;
    SSL *ssl;
    int remote, local;
};

static void destroy_tls(struct tls_bridge *b) {
    if (b->ssl) b->api.SSL_free(b->ssl);
    if (b->context) b->api.SSL_CTX_free(b->context);
    if (b->remote >= 0) close(b->remote);
    if (b->api.library) dlclose(b->api.library);
    if (b->local >= 0) close(b->local);
    free(b);
}

static int nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int want(struct tls_bridge *b, int result) {
    int error = b->api.SSL_get_error(b->ssl, result);
    if (error == SSL_ERROR_WANT_READ) return POLLIN;
    if (error == SSL_ERROR_WANT_WRITE) return POLLOUT;
    return 0;
}

static int64_t monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Detect the owner's write-half shutdown even when unread plaintext remains
 * queued on the socket. A stalled normal transfer must remain usable. */
static int close_monitor(int fd) {
#ifdef __APPLE__
    int monitor = kqueue();
    if (monitor < 0) return -1;
    struct kevent event;
    EV_SET(&event, fd, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(monitor, &event, 1, NULL, 0, NULL) < 0) { close(monitor); return -1; }
    return monitor;
#else
    return fd;
#endif
}

static int owner_shut_down(int monitor) {
#ifdef __APPLE__
    struct kevent event;
    const struct timespec zero = {0, 0};
    return kevent(monitor, NULL, 0, &event, 1, &zero) > 0 && (event.flags & EV_EOF);
#elif defined(POLLRDHUP)
    struct pollfd p = { .fd = monitor, .events = POLLRDHUP };
    return poll(&p, 1, 0) > 0 && (p.revents & (POLLRDHUP | POLLHUP));
#else
    uint8_t byte;
    return recv(monitor, &byte, 1, MSG_PEEK | MSG_DONTWAIT) == 0;
#endif
}

/* One thread owns SSL state; both sides of the relay are nonblocking. */
static void *tls_main(void *opaque) {
    struct tls_bridge *b = opaque;
    uint8_t outgoing[65536], incoming[65536];
    size_t out_at = 0, out_len = 0, in_at = 0, in_len = 0;
    int read_want = POLLIN, write_want = POLLOUT;
    int remote_ready = POLLIN | POLLOUT;
    int local_ready = POLLIN | POLLOUT;
    int monitor = close_monitor(b->local);
    if (monitor < 0) { destroy_tls(b); return NULL; }
    int64_t close_deadline = 0;
    for (;;) {
        if (out_at == out_len && (local_ready & POLLIN)) {
            ssize_t n = recv(b->local, outgoing, sizeof(outgoing), 0);
            if (n == 0) break;
            if (n > 0) { out_at = 0; out_len = (size_t)n; write_want = POLLOUT; }
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
        }
        if (out_at < out_len && (remote_ready & write_want)) {
            int n = b->api.SSL_write(b->ssl, outgoing + out_at, (int)(out_len - out_at));
            if (n > 0) { out_at += (size_t)n; write_want = POLLOUT; }
            else { write_want = want(b, n); if (!write_want) break; }
        }
        if (in_at == in_len && ((remote_ready & read_want) || b->api.SSL_pending(b->ssl))) {
            int n = b->api.SSL_read(b->ssl, incoming, sizeof(incoming));
            if (n > 0) { in_at = 0; in_len = (size_t)n; read_want = POLLIN; }
            else { read_want = want(b, n); if (!read_want) break; }
        }
        if (in_at < in_len && (local_ready & POLLOUT)) {
            ssize_t n = send(b->local, incoming + in_at, in_len - in_at, MSG_NOSIGNAL);
            if (n > 0) in_at += (size_t)n;
            else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) break;
        }
        struct pollfd fds[2] = {
            { .fd = b->local, .events = (out_at == out_len ? POLLIN : 0) | (in_at < in_len ? POLLOUT : 0) },
            { .fd = b->remote, .events = (in_at == in_len ? read_want : 0) | (out_at < out_len ? write_want : 0) }
        };
        // Check for owner shutdown periodically while an SSL write is stalled.
        // Give queued close messages time to flush, but never wait indefinitely.
        int timeout = out_at < out_len ? 100 : -1;
        if (!close_deadline && out_at < out_len && owner_shut_down(monitor)) {
            close_deadline = monotonic_ms() + 5000;
        }
        if (close_deadline) {
            int64_t remaining = close_deadline - monotonic_ms();
            if (remaining <= 0) break;
            if (timeout < 0 || remaining < timeout) timeout = (int)remaining;
        }
        if (in_at == in_len && b->api.SSL_pending(b->ssl)) { remote_ready = POLLIN; local_ready = POLLOUT; continue; }
        int rc = poll(fds, 2, timeout);
        if (rc < 0 && errno == EINTR) continue;
        if (rc == 0) { local_ready = remote_ready = 0; continue; }
        if (rc < 0 || (fds[0].revents & (POLLERR | POLLNVAL)) || (fds[1].revents & (POLLERR | POLLNVAL))) break;
        local_ready = fds[0].revents;
        remote_ready = fds[1].revents;
        if (local_ready & POLLHUP) local_ready |= POLLIN;
        if (remote_ready & POLLHUP) remote_ready |= POLLIN;
    }
#ifdef __APPLE__
    close(monitor);
#endif
    destroy_tls(b);
    return NULL;
}

int32_t blood_adb_tls_upgrade(int32_t socket, const uint8_t *key, size_t length) {
    if (length == 0 || length > 4096 || memchr(key, 0, length)) return -1101;
    char key_path[4097];
    memcpy(key_path, key, length); key_path[length] = 0;
    struct tls_bridge *b = calloc(1, sizeof(*b));
    if (!b) return -1101;
    b->remote = -1; b->local = -1;
    int rc = load_tls(&b->api);
    if (rc) { destroy_tls(b); return rc; }
    b->context = b->api.SSL_CTX_new(b->api.TLS_client_method());
    if (!b->context || configure_identity(&b->api, b->context, key_path)) { rc = -1101; goto failed; }
    /* The upstream ADB client uses a private client key and accepts self-signed device certificates. */
    b->api.SSL_CTX_set_verify(b->context, SSL_VERIFY_NONE, NULL);
    b->api.SSL_CTX_set_client_cert_cb(b->context, choose_client_cert);
    b->remote = dup(socket);
    if (b->remote < 0) { rc = -1102; goto failed; }
    struct timeval timeout = { .tv_sec = 15, .tv_usec = 0 };
    setsockopt(b->remote, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(b->remote, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    b->ssl = b->api.SSL_new(b->context);
    if (!b->ssl || b->api.SSL_set_fd(b->ssl, b->remote) != 1) { rc = -1102; goto failed; }
    handshake_api = &b->api;
    int connected = b->api.SSL_connect(b->ssl);
    handshake_api = NULL;
    if (connected != 1) { rc = -1102; goto failed; }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) { rc = -1102; goto failed; }
    b->local = pair[1];
#ifdef SO_NOSIGPIPE
    const int enabled = 1;
    setsockopt(pair[0], SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
    setsockopt(pair[1], SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
    setsockopt(b->remote, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
#endif
    if (nonblocking(b->remote) || nonblocking(b->local)) { close(pair[0]); rc = -1102; goto failed; }
    pthread_t worker;
    if (pthread_create(&worker, NULL, tls_main, b) != 0) { close(pair[0]); rc = -1102; goto failed; }
    pthread_detach(worker);
    return pair[0];
failed:
    destroy_tls(b);
    return rc;
}
#endif
