// Minimal XDP capture program for the nsmBit stage-0 probe.
//
// Contract:
//   * always return XDP_PASS; the mirrored packet is never dropped or modified;
//   * copy at most `snaplen` bytes of the original L2 frame (VLAN tags included)
//     into a ring buffer entry;
//   * when the ring buffer is full, drop only the copy and increment a
//     per-CPU counter. Traffic keeps flowing.
//
// The object is compiled for the generic `bpf` target by src/build.rs with
// clang -O2 -g. BTF is emitted so aya can discover the map definitions and
// libbpf can load the same object.

typedef unsigned char __u8;
typedef unsigned int __u32;
typedef unsigned long long __u64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#define XDP_PASS 2

#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_RINGBUF 27

#define DEFAULT_SNAPLEN 9000
#define MAX_CAPTURE_BYTES 65535

/* bpf_ringbuf_reserve() requires its size argument to be a compile-time
 * constant (ARG_CONST_ALLOC_SIZE_OR_ZERO). The record length depends on the
 * runtime snaplen, so this program builds the record in a per-CPU scratch
 * buffer and hands it to bpf_ringbuf_output() instead. That helper accepts a
 * bounded variable size, which lets the ring buffer store exactly
 * `sizeof(header) + cap_len` bytes per packet: small packets use small slots,
 * so an 8 MiB ring buffer absorbs a normal burst without spurious drops. */

/* Minimal prefix of struct xdp_md from linux/bpf.h. Only data/data_end are
 * accessed; defining it locally keeps the build independent of kernel headers
 * on the build host. */
struct xdp_md_min {
    __u32 data;
    __u32 data_end;
    __u32 data_meta;
    __u32 ingress_ifindex;
    __u32 rx_queue_index;
    __u32 egress_ifindex;
};

struct record_hdr {
    __u64 ts_ns;   /* CLOCK_MONOTONIC nanoseconds from bpf_ktime_get_ns(). */
    __u32 cap_len; /* bytes copied into this record. */
    __u32 orig_len;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 8 * 1024 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} config SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drops SEC(".maps");

/* Per-CPU staging area for one record. The value is exactly large enough for
 * the header plus a maximum-size frame, so the verifier can prove that
 * bpf_xdp_load_bytes() and bpf_ringbuf_output() stay inside it. */
struct record_buf {
    struct record_hdr header;
    unsigned char payload[MAX_CAPTURE_BYTES];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct record_buf);
} scratch SEC(".maps");

static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
/* BPF_FUNC_ringbuf_output (130) accepts a bounded variable size, unlike
 * bpf_ringbuf_reserve(). It returns 0 on success and a negative error when the
 * ring buffer is full. */
static long (*bpf_ringbuf_output)(void *ringbuf, void *data, __u64 size,
                                  __u64 flags) = (void *)130;
/* BPF_FUNC_xdp_load_bytes, available since Linux 5.18. The userspace probe
 * checks the kernel version before attaching and reports a clear error on
 * older kernels instead of pretending the program works. */
static long (*bpf_xdp_load_bytes)(struct xdp_md_min *ctx, __u32 offset, void *buf,
                                  __u32 len) = (void *)189;

static __attribute__((always_inline)) void count_drop(void) {
    __u32 key = 0;
    __u64 *value = bpf_map_lookup_elem(&drops, &key);
    if (value)
        *value += 1;
}

SEC("xdp")
int xdp_capture(struct xdp_md_min *ctx) {
    unsigned char *data = (unsigned char *)(unsigned long)ctx->data;
    unsigned char *data_end = (unsigned char *)(unsigned long)ctx->data_end;
    if (data_end <= data)
        return XDP_PASS;

    __u32 pkt_len = (__u32)(data_end - data);

    __u32 key = 0;
    __u32 snaplen = DEFAULT_SNAPLEN;
    __u32 *configured = bpf_map_lookup_elem(&config, &key);
    if (configured)
        snaplen = *configured;
    if (snaplen == 0 || snaplen > MAX_CAPTURE_BYTES)
        snaplen = DEFAULT_SNAPLEN;

    __u32 cap_len = pkt_len < snaplen ? pkt_len : snaplen;
    if (cap_len > MAX_CAPTURE_BYTES)
        cap_len = MAX_CAPTURE_BYTES;
    if (cap_len == 0)
        return XDP_PASS;

    struct record_buf *record = bpf_map_lookup_elem(&scratch, &key);
    if (!record) {
        count_drop();
        return XDP_PASS;
    }

    long copied = bpf_xdp_load_bytes(ctx, 0, record->payload, cap_len);
    if (copied < 0) {
        /* The copy is dropped; the original packet is still passed. */
        count_drop();
        return XDP_PASS;
    }

    record->header.ts_ns = bpf_ktime_get_ns();
    record->header.cap_len = cap_len;
    record->header.orig_len = pkt_len;

    __u64 record_len = (__u64)sizeof(struct record_hdr) + cap_len;
    if (bpf_ringbuf_output(&events, record, record_len, 0) < 0) {
        /* Ring buffer full: drop only the copy and keep passing traffic. */
        count_drop();
    }
    return XDP_PASS;
}

char _license[] SEC("license") = "Dual BSD/GPL";
