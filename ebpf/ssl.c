#include "vmlinux.h"
#include "maps.h"
#include "ssl.h"

// Helper function to extract FD from SSL structure based on version
static __always_inline int get_ssl_fd_write(void *ssl) {
    // Try OpenSSL 3.0.0 first
    struct ssl_st_v3_0_0 ssl_v3;
    if (bpf_probe_read_user(&ssl_v3, sizeof(ssl_v3), ssl) == 0) {
        struct bio_st_v3_0_0 wbio;
        if (bpf_probe_read(&wbio, sizeof(wbio), ssl_v3.wbio) == 0) {
            return wbio.num;
        }
    }

    // Try OpenSSL 1.1.1
    struct ssl_st_v1_1_1 ssl_v1_1;
    if (bpf_probe_read_user(&ssl_v1_1, sizeof(ssl_v1_1), ssl) == 0) {
        struct bio_st_v1_1_1 wbio;
        if (bpf_probe_read(&wbio, sizeof(wbio), ssl_v1_1.wbio) == 0) {
            return wbio.num;
        }
    }

    // Try OpenSSL 1.0.2
    struct ssl_st_v1_0_2 ssl_v1_0;
    if (bpf_probe_read_user(&ssl_v1_0, sizeof(ssl_v1_0), ssl) == 0) {
        struct bio_st_v1_0_2 wbio;
        if (bpf_probe_read(&wbio, sizeof(wbio), ssl_v1_0.wbio) == 0) {
            return wbio.num;
        }
    }

    return -1; // Failed to get FD
}

static __always_inline int get_ssl_fd_read(void *ssl) {
    // Try OpenSSL 3.0.0 first
    struct ssl_st_v3_0_0 ssl_v3;
    if (bpf_probe_read_user(&ssl_v3, sizeof(ssl_v3), ssl) == 0) {
        struct bio_st_v3_0_0 rbio;
        if (bpf_probe_read(&rbio, sizeof(rbio), ssl_v3.rbio) == 0) {
            return rbio.num;
        }
    }

    // Try OpenSSL 1.1.1
    struct ssl_st_v1_1_1 ssl_v1_1;
    if (bpf_probe_read_user(&ssl_v1_1, sizeof(ssl_v1_1), ssl) == 0) {
        struct bio_st_v1_1_1 rbio;
        if (bpf_probe_read(&rbio, sizeof(rbio), ssl_v1_1.rbio) == 0) {
            return rbio.num;
        }
    }

    // Try OpenSSL 1.0.2
    struct ssl_st_v1_0_2 ssl_v1_0;
    if (bpf_probe_read_user(&ssl_v1_0, sizeof(ssl_v1_0), ssl) == 0) {
        struct bio_st_v1_0_2 rbio;
        if (bpf_probe_read(&rbio, sizeof(rbio), ssl_v1_0.rbio) == 0) {
            return rbio.num;
        }
    }

    return -1; // Failed to get FD
}