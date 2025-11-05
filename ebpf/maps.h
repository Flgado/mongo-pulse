#ifndef MAPS_H
#define MAPS_H
#include "vmlinux.h"
#include <bpf/bpf_tracing.h>

#define MAX_QUERY_LEN 65355 // Max query length we support (64KB)
#define STACK_SIZE 32

struct read_args {
  __u64 fd;
  __u64 size;
  __u64 read_start_ns;
  __u64 buf;  // Change to __u64 to store pointer as integer
};

// Add SSL read args for correlating SSL_read enter/exit
struct ssl_read_args {
  __u32 fd;
  __u64 buf;  // Use __u64 to store pointer as integer
  int num;
  __u64 readbytes_ptr;  // Pointer to readbytes for uretprobe
};

struct connection_event_t {
    __u32 fd;
    __u32 port;
    __u8 dst_ip[16];  // IPv4-mapped IPv6 format
    __u8 flags;       // 0=IPv4, 1=IPv6
};

struct mongodb_timing_t {
    __u64 start_time;
    __u8 padding[8];  // Just for alignment
};

struct sock_key {
    __u32 pid;
    __u32 fd;
};

// Maps
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct sock_key);
    __type(value, struct connection_event_t);
} connections SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} mongo_queries SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 1024);
  __type(key, struct sock_key);
  __type(value, struct mongodb_timing_t);
} timing SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 18);
} query_timings SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u64); // pid_tgid
  __uint(value_size, sizeof(struct read_args));
  __uint(max_entries, 10240);
} active_reads SEC(".maps");

// New map for SSL read tracking
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __type(key, __u64); // pid_tgid
  __type(value, struct ssl_read_args);
  __uint(max_entries, 10240);
} active_ssl_reads SEC(".maps");

// Go-specific structures
struct go_interface {
    void *tab;
    void *data;
};

struct go_slice {
    void *array;
    __u64 len;
    __u64 cap;
};

struct go_string {
    char *str;
    __u64 len;
};

// Go net.Conn interface tracking
struct go_conn_args {
    __u32 fd;
    __u64 conn_ptr;  // Go net.Conn interface pointer
    __u64 buf_ptr;   // Buffer pointer
    __u64 buf_len;   // Buffer length
};

// Go runtime function arguments
struct go_runtime_args {
    __u64 goroutine_id;
    __u64 conn_ptr;
    __u64 start_time;
};

// New maps for Go tracking
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64); // goroutine ID or pid_tgid
    __type(value, struct go_conn_args);
    __uint(max_entries, 10240);
} go_active_reads SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64); // goroutine ID or pid_tgid
    __type(value, struct go_conn_args);
    __uint(max_entries, 10240);
} go_active_writes SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64); // conn interface pointer
    __type(value, __u32); // file descriptor
    __uint(max_entries, 1024);
} go_conn_fd_map SEC(".maps");

// Map to track Go runtime information
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64); // pid_tgid
    __type(value, struct go_runtime_args);
    __uint(max_entries, 1024);
} go_runtime_info SEC(".maps");

#endif