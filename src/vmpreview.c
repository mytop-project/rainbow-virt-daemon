#define _GNU_SOURCE

#include "rvd_vmpreview.h"

#include <libvirt/libvirt.h>
#include <libvirt/virterror.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* The VM display and serial previews of LibvirtDisplayPreview.kt and LibvirtSerialConsole.kt, with the C API in place
 * of their Python scripts. */

#define MAX_IMAGE_BYTES (8 * 1024 * 1024)
#define MAX_CONSOLE_BYTES 1024

static void quiet(void *data, virErrorPtr error)
{
    (void)data;
    (void)error;
}

/* The domain, when it is still the activation `expected_domain_id` on `uri`. RVD_PREVIEW_OK with *out, or a code. */
static int bound_domain(virConnectPtr conn, const char *uri, const char *uuid, int expected_domain_id, virDomainPtr *out)
{
    *out = NULL;
    const char *type = virConnectGetType(conn);
    char *actual = virConnectGetURI(conn);
    int ok = type != NULL && strcmp(type, "QEMU") == 0 && actual != NULL && strcmp(actual, uri) == 0;
    free(actual);
    if (!ok) {
        return RVD_PREVIEW_FAILED;
    }
    virDomainPtr dom = virDomainLookupByUUIDString(conn, uuid);
    if (dom == NULL) {
        virErrorPtr e = virGetLastError();
        return e != NULL && e->code == VIR_ERR_NO_DOMAIN ? RVD_PREVIEW_EXECUTION_CHANGED : RVD_PREVIEW_FAILED;
    }
    char found[VIR_UUID_STRING_BUFLEN];
    int active = virDomainIsActive(dom);
    unsigned int id = virDomainGetID(dom);
    if (virDomainGetUUIDString(dom, found) != 0 || strcmp(found, uuid) != 0 || active != 1 || id == (unsigned int)-1 ||
        id == 0 || (int)id != expected_domain_id) {
        virDomainFree(dom);
        return RVD_PREVIEW_EXECUTION_CHANGED;
    }
    *out = dom;
    return RVD_PREVIEW_OK;
}

static int still_bound(virConnectPtr conn, const char *uri, const char *uuid, int domain_id)
{
    virDomainPtr again = NULL;
    int code = bound_domain(conn, uri, uuid, domain_id, &again);
    if (again != NULL) {
        virDomainFree(again);
    }
    return code == RVD_PREVIEW_OK;
}

static int dimensions_ok(long long width, long long height)
{
    return width >= 1 && width <= 4096 && height >= 1 && height <= 4096 && width * height <= 4096LL * 2160;
}

/* Kotlin preparePreviewImage: a PNG whose IHDR is in bounds, or a PPM packed to three bytes a pixel (QEMU can write the
 * four-byte-aligned Pixman stride). Rewrites `image` in place and returns its new length, or 0. */
static size_t prepare_image(unsigned char *image, size_t size, const char *mime)
{
    static const unsigned char png[8] = {0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a};
    if (strcmp(mime, "image/png") == 0) {
        if (size < 33 || memcmp(image, png, 8) != 0) {
            return 0;
        }
        uint32_t length = (uint32_t)image[8] << 24 | (uint32_t)image[9] << 16 | (uint32_t)image[10] << 8 | image[11];
        if (length != 13 || memcmp(image + 12, "IHDR", 4) != 0) {
            return 0;
        }
        int32_t width = (int32_t)((uint32_t)image[16] << 24 | (uint32_t)image[17] << 16 | (uint32_t)image[18] << 8 | image[19]);
        int32_t height = (int32_t)((uint32_t)image[20] << 24 | (uint32_t)image[21] << 16 | (uint32_t)image[22] << 8 | image[23]);
        return dimensions_ok(width, height) ? size : 0;
    }
    /* P6 WIDTH HEIGHT 255, each separated by whitespace, then one whitespace (or CRLF) */
    size_t i = 0;
    if (size < 3 || image[0] != 'P' || image[1] != '6') {
        return 0;
    }
    i = 2;
    long long values[3];
    for (int v = 0; v < 3; v++) {
        size_t spaces = 0;
        while (i < size && i < 128 && (image[i] == ' ' || image[i] == '\t' || image[i] == '\r' || image[i] == '\n')) {
            i++;
            spaces++;
        }
        size_t digits = 0;
        long long value = 0;
        while (i < size && i < 128 && image[i] >= '0' && image[i] <= '9' && digits < 4) {
            value = value * 10 + (image[i] - '0');
            i++;
            digits++;
        }
        if (spaces == 0 || digits == 0 || (i < size && image[i] >= '0' && image[i] <= '9')) {
            return 0;
        }
        values[v] = value;
    }
    if (values[2] != 255 || i >= size) {
        return 0;
    }
    if (image[i] == '\r' && i + 1 < size && image[i + 1] == '\n') {
        i += 2;
    } else if (image[i] == ' ' || image[i] == '\t' || image[i] == '\r' || image[i] == '\n') {
        i += 1;
    } else {
        return 0;
    }
    long long width = values[0], height = values[1];
    if (!dimensions_ok(width, height)) {
        return 0;
    }
    size_t header = i, packed_row = (size_t)(3 * width), packed = header + packed_row * (size_t)height;
    if (size == packed) {
        return size;
    }
    size_t stride = (packed_row + 3) & ~(size_t)3;
    if (size != header + stride * (size_t)height) {
        return 0;
    }
    for (long long row = 0; row < height; row++) {
        memmove(image + header + (size_t)row * packed_row, image + header + (size_t)row * stride, packed_row);
    }
    return packed;
}

int rvd_vm_screenshot(const char *uri, const char *uuid, int domain_id, rvd_vm_image *out, char *reason, size_t size)
{
    memset(out, 0, sizeof *out);
    virSetErrorFunc(NULL, quiet);
    virConnectPtr conn = virConnectOpen(uri);
    if (conn == NULL) {
        snprintf(reason, size, "Could not capture the active VM display. See the service log.");
        return RVD_PREVIEW_FAILED;
    }
    virDomainPtr dom = NULL;
    int code = bound_domain(conn, uri, uuid, domain_id, &dom);
    unsigned char *image = NULL;
    size_t used = 0;
    if (code == RVD_PREVIEW_OK) {
        virStreamPtr stream = virStreamNew(conn, 0);
        char *mime = stream ? virDomainScreenshot(dom, stream, 0, 0) : NULL;
        int complete = 0;
        if (mime == NULL || (strcmp(mime, "image/png") != 0 && strcmp(mime, "image/x-portable-pixmap") != 0)) {
            code = RVD_PREVIEW_FAILED;
        } else {
            snprintf(out->mime, sizeof out->mime, "%s", mime);
            image = malloc(MAX_IMAGE_BYTES + 1);
            for (;;) {
                if (image == NULL) {
                    code = RVD_PREVIEW_FAILED;
                    break;
                }
                int got = virStreamRecv(stream, (char *)image + used, MAX_IMAGE_BYTES + 1 - used);
                if (got < 0) {
                    code = RVD_PREVIEW_FAILED;
                    break;
                }
                if (got == 0) {
                    complete = virStreamFinish(stream) == 0;
                    if (!complete) {
                        code = RVD_PREVIEW_FAILED;
                    }
                    break;
                }
                used += (size_t)got;
                if (used > MAX_IMAGE_BYTES) {
                    code = RVD_PREVIEW_TOO_LARGE;
                    break;
                }
            }
        }
        free(mime);
        if (stream != NULL) {
            if (!complete) {
                virStreamAbort(stream);
            }
            virStreamFree(stream);
        }
        if (code == RVD_PREVIEW_OK && !still_bound(conn, uri, uuid, domain_id)) {
            code = RVD_PREVIEW_EXECUTION_CHANGED;
        }
        virDomainFree(dom);
    }
    virConnectClose(conn);
    if (code == RVD_PREVIEW_OK) {
        size_t length = used > 0 ? prepare_image(image, used, out->mime) : 0;
        if (length == 0) {
            free(image);
            snprintf(reason, size, "The VM display is invalid or exceeds the preview dimension limit");
            return RVD_PREVIEW_FAILED;
        }
        out->data = image;
        out->length = length;
        return RVD_PREVIEW_OK;
    }
    free(image);
    if (code == RVD_PREVIEW_TOO_LARGE) {
        snprintf(reason, size, "The VM display exceeded the 8 MiB preview limit");
    } else if (code != RVD_PREVIEW_EXECUTION_CHANGED) {
        snprintf(reason, size, "Could not capture the active VM display. See the service log.");
    }
    return code;
}

static long long monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int rvd_vm_console(const char *uri, const char *uuid, int domain_id, char *output, size_t *length, char *reason, size_t size)
{
    *length = 0;
    virSetErrorFunc(NULL, quiet);
    virConnectPtr conn = virConnectOpen(uri);
    if (conn == NULL) {
        snprintf(reason, size, "Could not read a safe serial console from the active VM. See the service log.");
        return RVD_PREVIEW_FAILED;
    }
    virDomainPtr dom = NULL;
    int code = bound_domain(conn, uri, uuid, domain_id, &dom);
    if (code == RVD_PREVIEW_OK) {
        virStreamPtr stream = virStreamNew(conn, VIR_STREAM_NONBLOCK);
        if (stream == NULL || virDomainOpenConsole(dom, NULL, stream, VIR_DOMAIN_CONSOLE_SAFE) != 0) {
            code = RVD_PREVIEW_FAILED;
        } else if (!still_bound(conn, uri, uuid, domain_id)) {
            code = RVD_PREVIEW_EXECUTION_CHANGED;
        } else {
            long long deadline = monotonic_ms() + 3000;
            while (*length < MAX_CONSOLE_BYTES && monotonic_ms() < deadline) {
                int got = virStreamRecv(stream, output + *length, MAX_CONSOLE_BYTES - *length);
                if (got == -2) {
                    struct timespec tick = {0, 50 * 1000 * 1000};
                    nanosleep(&tick, NULL);
                } else if (got <= 0) {
                    if (got < 0) {
                        code = RVD_PREVIEW_FAILED;
                    }
                    break;
                } else {
                    *length += (size_t)got;
                }
            }
            if (code == RVD_PREVIEW_OK && !still_bound(conn, uri, uuid, domain_id)) {
                code = RVD_PREVIEW_EXECUTION_CHANGED;
            }
        }
        if (stream != NULL) {
            virStreamAbort(stream);
            virStreamFree(stream);
        }
        virDomainFree(dom);
    }
    virConnectClose(conn);
    if (code != RVD_PREVIEW_OK) {
        *length = 0;
        if (code != RVD_PREVIEW_EXECUTION_CHANGED) {
            snprintf(reason, size, "Could not read a safe serial console from the active VM. See the service log.");
        }
    }
    return code;
}

char *rvd_base64(const unsigned char *data, size_t length)
{
    char *text = malloc(((length + 2) / 3) * 4 + 1);
    if (text != NULL) {
        EVP_EncodeBlock((unsigned char *)text, data, (int)length);
    }
    return text;
}
