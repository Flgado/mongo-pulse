#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "maps.h"
#include "ssl.h"
#include "ssl.c"

#define MAX_PAYLOAD_SIZE 1024
#define OP_MSG 2013

#define AF_INET    2   /* Internet IP Protocol */
#define AF_INET6   10  /* IP version 6 */
#define AF_UNIX    1   /* Unix domain sockets */

struct mongodb_header {
    __u32 message_length;
    __u32 request_id;
    __u32 response_to;
    __u32 op_code;
};

struct query_timing_t {
    __u32 pid;
    __u32 fd;
    __u32 delta;
    __u32 request_id;
};

struct mongodb_event {
    __u32 pid;
    __u32 fd;
    __u32 request_id;
    __u32 payload_size;
    __u8 encrypted;  // Add encrypted flag
    __u8 padding[3]; // padding
    struct connection_event_t connection;
    __u8 payload[MAX_PAYLOAD_SIZE];
};


static __always_inline void send(struct mongodb_event *event) {
    if(event == NULL){
        return;
    }

    struct sock_key key;
    key.pid = event->pid;
    key.fd = event->fd;
    
    bpf_ringbuf_submit(event, 0);

    struct mongodb_timing_t timing_entry = {
        .start_time = bpf_ktime_get_ns()
    };
    bpf_map_update_elem(&timing, &key, &timing_entry, BPF_ANY);
}

static __always_inline int mongodb_write(__u32 fd, void *buf, size_t buf_len, __u8 encrypted) {
    if(buf_len < sizeof(struct mongodb_header)){
        return 1;
    }

    struct mongodb_header header;
    if (bpf_probe_read_user(&header, sizeof(header), buf)){
        return 1;
    }

    if (header.op_code != OP_MSG){
        return 1;
    }

    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct sock_key key = {
        .pid = pid,
        .fd = fd,
    };

    struct mongodb_event *event = bpf_ringbuf_reserve(&mongo_queries, sizeof(*event), 0);
    if (!event){
        return 1;
    }

    struct connection_event_t *conn = bpf_map_lookup_elem(&connections, &key);
    if (conn != NULL) {
        __builtin_memcpy(&event->connection, conn, sizeof(struct connection_event_t));
    } else {
        __builtin_memset(&event->connection, 0, sizeof(struct connection_event_t));
    }

    event->pid = pid;
    event->fd = fd;
    event->request_id = header.request_id;
    event->encrypted = encrypted;

    __u32 payload_size = buf_len - sizeof(struct mongodb_header);
    if (payload_size > MAX_PAYLOAD_SIZE)
        payload_size = MAX_PAYLOAD_SIZE;
    
    event->payload_size = payload_size;

    // Copy payload to event (skip the header)
    if (bpf_probe_read_user(event->payload, payload_size, (char *)buf + sizeof(struct mongodb_header))) {
        bpf_ringbuf_discard(event, 0);
        return 1;
    }

    send(event);

    return 0;
}

static __always_inline int mongodb_read(__u32 fd, void *buf, size_t bytes_read) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if(bytes_read < sizeof(struct mongodb_header)){
        return 1;
    }

    // some driver reads might be partial, so we read the first 16 bytes carefully
    // go driver for example read first the 4 bytes (message_length) for buffering the expected size, then the full message later
    __u32 first_bytes = 0, second_bytes = 0, third_bytes = 0, fourth_bytes = 0;
    if (bytes_read >= 4) bpf_probe_read_user(&first_bytes, 4, buf);
    if (bytes_read >= 8) bpf_probe_read_user(&second_bytes, 4, (char*)buf + 4);
    if (bytes_read >= 12) bpf_probe_read_user(&third_bytes, 4, (char*)buf + 8);
    if (bytes_read >= 16) bpf_probe_read_user(&fourth_bytes, 4, (char*)buf + 12);
    
    struct mongodb_header header;

    // for drivers that read full message at once
    if(fourth_bytes == OP_MSG){
        if (bpf_probe_read_user(&header, sizeof(header), buf)){
            return 1;
        }
    // for drivers that read in parts (e.g., first 4 bytes, then full message)
    } else if (third_bytes == OP_MSG){
        header.message_length = 0;
        header.request_id = first_bytes;
        header.response_to = second_bytes;
        header.op_code = third_bytes;
    }else {
        return 1;
    }

    struct sock_key key = {
        .pid = pid,
        .fd = fd,
    };

    struct mongodb_timing_t *timing_entry = bpf_map_lookup_elem(&timing, &key);
    if(!timing_entry){
        return 1;
    }

    __u64 now = bpf_ktime_get_ns();
    __u32 delta = (now - timing_entry->start_time);
    
    bpf_map_delete_elem(&timing, &key);
    
    struct query_timing_t *timing_event = bpf_ringbuf_reserve(&query_timings, sizeof(*timing_event), 0);
    if (timing_event) {
        timing_event->pid = pid;
        timing_event->fd = fd;
        timing_event->delta = delta;
        timing_event->request_id = header.response_to;
        bpf_ringbuf_submit(timing_event, 0);
    }

    return 0;
}

SEC("tp/syscalls/sys_enter_write")
int handle_write(struct trace_event_raw_sys_enter *ctx) {
    return mongodb_write((__u32)ctx->args[0], (void *)ctx->args[1], (size_t)ctx->args[2], 0);
}

SEC("tp/syscalls/sys_enter_read")
int handle_enter_read(struct trace_event_raw_sys_enter *ctx) {
    __u64 key = bpf_get_current_pid_tgid();
    struct read_args args = {
        .fd = ctx->args[0],
        .buf = (__u64)ctx->args[1],
        .size = ctx->args[2],
    };
    bpf_map_update_elem(&active_reads, &key, &args, BPF_ANY);
    return 0;
}

SEC("tp/syscalls/sys_exit_read")
int handle_exit_read(struct trace_event_raw_sys_exit *ctx) {
    __u64 key = bpf_get_current_pid_tgid();
    
    struct read_args *args = bpf_map_lookup_elem(&active_reads, &key);
    if (args && ctx->ret > 0) {
        mongodb_read(args->fd, (void *)args->buf, ctx->ret);
        bpf_map_delete_elem(&active_reads, &key);
    }
    return 0;
}

SEC("tp/syscalls/sys_enter_close")
int handle_close(struct syscall_trace_enter *ctx) {
    struct sock_key key = {
        .pid = bpf_get_current_pid_tgid() >> 32,
        .fd = ctx->args[0],
    };

    bpf_map_delete_elem(&connections, &key);
    return 0;  
}

SEC("tp/syscalls/sys_enter_connect")
int handle_connect(struct trace_event_raw_sys_enter *ctx) {
    struct sockaddr sa;
    struct sockaddr *addr_ptr = (struct sockaddr *)ctx->args[1];
    
    if (!addr_ptr) {
        return 0;
    }

    if (bpf_probe_read_user(&sa, sizeof(sa), addr_ptr)) {
        return 0;
    }

    struct sock_key key = {
        .pid = bpf_get_current_pid_tgid() >> 32,
        .fd = ctx->args[0],
    };

    struct connection_event_t event = {
        .fd = ctx->args[0],
    };

    if (sa.sa_family == AF_INET) {
        struct sockaddr_in sa4;
        if (bpf_probe_read_user(&sa4, sizeof(sa4), addr_ptr)) {
            return 0;
        }
        
        event.port = bpf_ntohs(sa4.sin_port);
        
        event.dst_ip[10] = 0xff;
        event.dst_ip[11] = 0xff;
        __u32 ip4 = sa4.sin_addr.s_addr;
        event.dst_ip[12] = (ip4 >> 0) & 0xff;
        event.dst_ip[13] = (ip4 >> 8) & 0xff;
        event.dst_ip[14] = (ip4 >> 16) & 0xff;
        event.dst_ip[15] = (ip4 >> 24) & 0xff;
        
        event.flags = 0;
    } else if (sa.sa_family == AF_INET6) {
        struct sockaddr_in6 sa6;
        if (bpf_probe_read_user(&sa6, sizeof(sa6), addr_ptr)) {
            return 0;
        }
        
        event.port = bpf_ntohs(sa6.sin6_port);
        
        *(__u32 *)&event.dst_ip[0] = sa6.sin6_addr.in6_u.u6_addr32[0];
        *(__u32 *)&event.dst_ip[4] = sa6.sin6_addr.in6_u.u6_addr32[1]; 
        *(__u32 *)&event.dst_ip[8] = sa6.sin6_addr.in6_u.u6_addr32[2];
        *(__u32 *)&event.dst_ip[12] = sa6.sin6_addr.in6_u.u6_addr32[3];
        
        event.flags = 1;
    } else {
        return 0;
    }

    bpf_map_update_elem(&connections, &key, &event, BPF_ANY);

    return 0;
}


// OpenSSL 3.x SSL handlers
SEC("uprobe/SSL_write_ex")
int BPF_UPROBE(ssl_write_ex, void *ssl, void *buffer, size_t num, size_t *written) {
    bpf_printk("mongo-pulse: SSL_write_ex: num=%zu", num);
    
    int fd = get_ssl_fd_write(ssl);
    if (fd < 0) {
        bpf_printk("mongo-pulse: SSL_write_ex: failed to get FD");
        return 0;
    }
    
    mongodb_write(fd, buffer, num, 1);
    return 0;
}

SEC("uprobe/SSL_read_ex")
int BPF_UPROBE(ssl_read_ex, void *ssl, void *buffer, size_t num, size_t *readbytes) {
    bpf_printk("mongo-pulse: SSL_read_ex: num=%zu", num);
    
    int fd = get_ssl_fd_read(ssl);
    if (fd < 0) {
        bpf_printk("mongo-pulse: SSL_read_ex: failed to get FD");
        return 0;
    }
    
    // Store SSL read args for correlation with return
    __u64 key = bpf_get_current_pid_tgid();
    struct ssl_read_args args = {
        .fd = fd,
        .buf = (__u64)buffer,
        .num = num,
    };
    bpf_map_update_elem(&active_ssl_reads, &key, &args, BPF_ANY);
    return 0;
}

SEC("uretprobe/SSL_read_ex")
int BPF_URETPROBE(ssl_ret_read_ex) {
    int returnValue = PT_REGS_RC(ctx);
    __u64 key = bpf_get_current_pid_tgid();
    
    struct ssl_read_args *args = bpf_map_lookup_elem(&active_ssl_reads, &key);
    if (args && returnValue == 1) {
        mongodb_read(args->fd, (void*)args->buf, args->num);
        bpf_map_delete_elem(&active_ssl_reads, &key);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";