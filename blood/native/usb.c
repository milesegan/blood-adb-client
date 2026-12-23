/* libusb is optional. The bridge exposes USB ADB packets over a private socketpair,
 * leaving packet framing, authentication, and service handling to Blood. */
#include <stdint.h>
#include <stddef.h>

#if !defined(_WIN32) && __has_include(<libusb-1.0/libusb.h>)
#include <libusb-1.0/libusb.h>
#define HAS_LIBUSB 1
#elif !defined(_WIN32) && __has_include(<libusb.h>)
#include <libusb.h>
#define HAS_LIBUSB 1
#elif !defined(_WIN32) && __has_include("libusb-local.h")
#include "libusb-local.h"
#define HAS_LIBUSB 1
#elif !defined(_WIN32) && __has_include("/opt/homebrew/include/libusb-1.0/libusb.h")
#include "/opt/homebrew/include/libusb-1.0/libusb.h"
#define HAS_LIBUSB 1
#elif !defined(_WIN32) && __has_include("/usr/local/include/libusb-1.0/libusb.h")
#include "/usr/local/include/libusb-1.0/libusb.h"
#define HAS_LIBUSB 1
#endif

#ifndef HAS_LIBUSB
int32_t blood_adb_usb_open(uint32_t vendor, uint32_t product) {
    (void)vendor; (void)product;
    return -1000;
}
int32_t blood_adb_usb_list(uint8_t *out, size_t capacity) {
    (void)out; (void)capacity;
    return -1000;
}
#else
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

/* Resolve libusb at runtime so server and TCP users do not need it installed. */
struct usb_api {
    void *library;
    int (*init)(libusb_context **);
    void (*exit)(libusb_context *);
    ssize_t (*get_device_list)(libusb_context *, libusb_device ***);
    void (*free_device_list)(libusb_device **, int);
    int (*get_device_descriptor)(libusb_device *, struct libusb_device_descriptor *);
    int (*get_active_config_descriptor)(libusb_device *, struct libusb_config_descriptor **);
    void (*free_config_descriptor)(struct libusb_config_descriptor *);
    int (*open)(libusb_device *, libusb_device_handle **);
    void (*close)(libusb_device_handle *);
    int (*claim_interface)(libusb_device_handle *, int);
    int (*release_interface)(libusb_device_handle *, int);
    int (*set_interface_alt_setting)(libusb_device_handle *, int, int);
    int (*bulk_transfer)(libusb_device_handle *, unsigned char, unsigned char *, int, int *, unsigned int);
};

static int load_api(struct usb_api *api) {
    memset(api, 0, sizeof(*api));
    const char *path = getenv("ADBC_LIBUSB_PATH");
    if (path && *path) api->library = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!api->library) {
        const char *names[] = {
            "libusb-1.0.so.0", "libusb-1.0.dylib",
            "/opt/homebrew/lib/libusb-1.0.dylib", "/usr/local/lib/libusb-1.0.dylib"
        };
        for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
            api->library = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
            if (api->library) break;
        }
    }
    if (!api->library) return -1000;
#define LOAD(name) do { *(void **)(&api->name) = dlsym(api->library, "libusb_" #name); if (!api->name) goto missing; } while (0)
    LOAD(init); LOAD(exit); LOAD(get_device_list); LOAD(free_device_list);
    LOAD(get_device_descriptor); LOAD(get_active_config_descriptor); LOAD(free_config_descriptor);
    LOAD(open); LOAD(close); LOAD(claim_interface); LOAD(release_interface);
    LOAD(set_interface_alt_setting); LOAD(bulk_transfer);
#undef LOAD
    return 0;
missing:
    dlclose(api->library);
    api->library = NULL;
    return -1000;
}

struct endpoints {
    int iface, alternate;
    unsigned char in, out;
    unsigned int packet_size;
};

static int find_adb(struct usb_api *api, libusb_device *device, struct endpoints *ep) {
    struct libusb_config_descriptor *config = NULL;
    if (api->get_active_config_descriptor(device, &config) != 0) return 0;
    int found = 0;
    for (int i = 0; i < config->bNumInterfaces && !found; ++i) {
        const struct libusb_interface *iface = &config->interface[i];
        for (int j = 0; j < iface->num_altsetting && !found; ++j) {
            const struct libusb_interface_descriptor *alt = &iface->altsetting[j];
            int adb = alt->bInterfaceProtocol == 1 &&
                ((alt->bInterfaceClass == 0xff && alt->bInterfaceSubClass == 0x42) ||
                 (alt->bInterfaceClass == 0xdc && alt->bInterfaceSubClass == 2));
            if (!adb) continue;
            struct endpoints candidate = { .iface = alt->bInterfaceNumber, .alternate = alt->bAlternateSetting };
            for (int k = 0; k < alt->bNumEndpoints; ++k) {
                const struct libusb_endpoint_descriptor *end = &alt->endpoint[k];
                if ((end->bmAttributes & 3) != LIBUSB_TRANSFER_TYPE_BULK) continue;
                if (end->bEndpointAddress & LIBUSB_ENDPOINT_IN) candidate.in = end->bEndpointAddress;
                else {
                    candidate.out = end->bEndpointAddress;
                    candidate.packet_size = end->wMaxPacketSize & 0x7ff;
                }
            }
            if (candidate.in && candidate.out && candidate.packet_size) { *ep = candidate; found = 1; }
        }
    }
    api->free_config_descriptor(config);
    return found;
}

int32_t blood_adb_usb_list(uint8_t *out, size_t capacity) {
    struct usb_api api;
    int rc = load_api(&api);
    if (rc) return rc;
    libusb_context *context = NULL;
    rc = api.init(&context);
    if (rc) { dlclose(api.library); return rc; }
    libusb_device **devices = NULL;
    ssize_t count = api.get_device_list(context, &devices);
    size_t used = 0;
    if (count >= 0) {
        for (ssize_t i = 0; i < count; ++i) {
            struct libusb_device_descriptor desc;
            struct endpoints ep;
            if (api.get_device_descriptor(devices[i], &desc) || !find_adb(&api, devices[i], &ep)) continue;
            char row[32];
            int n = snprintf(row, sizeof(row), "%04x:%04x\n", desc.idVendor, desc.idProduct);
            if (n < 0 || (size_t)n > capacity - used) { rc = -1003; break; }
            memcpy(out + used, row, (size_t)n);
            used += (size_t)n;
        }
        api.free_device_list(devices, 1);
    } else rc = (int)count;
    api.exit(context);
    dlclose(api.library);
    return rc ? rc : (int32_t)used;
}

struct bridge {
    struct usb_api api;
    libusb_context *context;
    libusb_device_handle *handle;
    struct endpoints ep;
    int socket;
    atomic_int stop;
};

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static int socket_read(int fd, uint8_t *data, size_t length) {
    while (length) {
        ssize_t n = recv(fd, data, length, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        data += n; length -= (size_t)n;
    }
    return 0;
}

static int socket_write(int fd, const uint8_t *data, size_t length) {
    while (length) {
        ssize_t n = send(fd, data, length, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        data += n; length -= (size_t)n;
    }
    return 0;
}

static int usb_read(struct bridge *b, uint8_t *data, size_t length) {
    while (length && !atomic_load(&b->stop)) {
        int n = 0;
        int rc = b->api.bulk_transfer(b->handle, b->ep.in, data, (int)length, &n, 200);
        if (n > 0) { data += n; length -= (size_t)n; }
        if (rc != 0 && rc != LIBUSB_ERROR_TIMEOUT && rc != LIBUSB_ERROR_INTERRUPTED) return -1;
    }
    return length ? -1 : 0;
}

static int usb_write(struct bridge *b, uint8_t *data, size_t length) {
    size_t original = length;
    while (length && !atomic_load(&b->stop)) {
        int n = 0;
        int rc = b->api.bulk_transfer(b->handle, b->ep.out, data, (int)length, &n, 2000);
        if (rc != 0 || n <= 0) return -1;
        data += n; length -= (size_t)n;
    }
    if (length) return -1;
    if (original && original % b->ep.packet_size == 0) {
        int n = 0;
        if (b->api.bulk_transfer(b->handle, b->ep.out, NULL, 0, &n, 2000) != 0) return -1;
    }
    return 0;
}

static int packet_size(uint8_t header[24], size_t *length) {
    uint32_t command = get32(header);
    *length = get32(header + 12);
    return *length <= 1048576 && get32(header + 20) == (command ^ 0xffffffffu) ? 0 : -1;
}

static void stop_bridge(struct bridge *b) {
    atomic_store(&b->stop, 1);
    /* Wake the writer without publishing EOF to the client before cleanup. */
    shutdown(b->socket, SHUT_RD);
}

static void *read_usb(void *opaque) {
    struct bridge *b = opaque;
    uint8_t header[24];
    uint8_t *payload = malloc(1048576);
    if (payload) {
        while (!atomic_load(&b->stop)) {
            size_t length;
            if (usb_read(b, header, sizeof(header)) || packet_size(header, &length) || usb_read(b, payload, length) ||
                socket_write(b->socket, header, sizeof(header)) || socket_write(b->socket, payload, length)) break;
        }
        free(payload);
    }
    stop_bridge(b);
    return NULL;
}

static void destroy_bridge(struct bridge *b) {
    b->api.release_interface(b->handle, b->ep.iface);
    b->api.close(b->handle);
    b->api.exit(b->context);
    dlclose(b->api.library);
    close(b->socket);
    free(b);
}

static void *bridge_main(void *opaque) {
    struct bridge *b = opaque;
    pthread_t reader;
    if (pthread_create(&reader, NULL, read_usb, b) != 0) { stop_bridge(b); destroy_bridge(b); return NULL; }
    uint8_t header[24];
    uint8_t *payload = malloc(1048576);
    if (payload) {
        while (!atomic_load(&b->stop)) {
            size_t length;
            if (socket_read(b->socket, header, sizeof(header)) || packet_size(header, &length) ||
                socket_read(b->socket, payload, length) || usb_write(b, header, sizeof(header)) || usb_write(b, payload, length)) break;
        }
        free(payload);
    }
    stop_bridge(b);
    pthread_join(reader, NULL);
    destroy_bridge(b);
    return NULL;
}

int32_t blood_adb_usb_open(uint32_t vendor, uint32_t product) {
    struct bridge *b = calloc(1, sizeof(*b));
    if (!b) return -1003;
    int rc = load_api(&b->api);
    if (rc) { free(b); return rc; }
    rc = b->api.init(&b->context);
    if (rc) { dlclose(b->api.library); free(b); return rc; }
    libusb_device **devices = NULL;
    ssize_t count = b->api.get_device_list(b->context, &devices);
    libusb_device *selected = NULL;
    rc = -1001;
    if (count >= 0) {
        for (ssize_t i = 0; i < count; ++i) {
            struct libusb_device_descriptor desc;
            struct endpoints ep;
            if (b->api.get_device_descriptor(devices[i], &desc) ||
                (vendor != 0xffffffffu && desc.idVendor != vendor) ||
                (product != 0xffffffffu && desc.idProduct != product) || !find_adb(&b->api, devices[i], &ep)) continue;
            if (selected) { rc = -1002; selected = NULL; break; }
            selected = devices[i]; b->ep = ep;
        }
        if (selected) rc = b->api.open(selected, &b->handle);
        b->api.free_device_list(devices, 1);
    } else rc = (int)count;
    if (rc) goto error_context;
    rc = b->api.claim_interface(b->handle, b->ep.iface);
    if (rc) goto error_handle;
    if (b->ep.alternate) {
        rc = b->api.set_interface_alt_setting(b->handle, b->ep.iface, b->ep.alternate);
        if (rc) goto error_claim;
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) { rc = -1003; goto error_claim; }
#ifdef SO_NOSIGPIPE
    const int enabled = 1;
    setsockopt(pair[0], SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
    setsockopt(pair[1], SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled));
#endif
    b->socket = pair[1];
    atomic_init(&b->stop, 0);
    pthread_t worker;
    if (pthread_create(&worker, NULL, bridge_main, b) != 0) {
        close(pair[0]); close(pair[1]); rc = -1003; goto error_claim;
    }
    pthread_detach(worker);
    return pair[0];
error_claim:
    b->api.release_interface(b->handle, b->ep.iface);
error_handle:
    b->api.close(b->handle);
error_context:
    b->api.exit(b->context);
    dlclose(b->api.library);
    free(b);
    return rc;
}
#endif
