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

/* The ring buffer capacity is fixed when the map is created, so the stage-1
 * CLI loads one of several pre-built objects, each compiled with a different
 * RING_BUFFER_BYTES value (see src/build.rs):
 *
 *   - 8 MiB  is the stage-0 probe default (kept byte-for-byte compatible with
 *            the committed contract tests);
 *   - 64 MiB is the stage-1 production default;
 *   - 128/256 MiB are the larger configurable sizes; 256 MiB is the hard cap.
 *
 * RING_BUFFER_BYTES may be overridden with -D at compile time; the #ifndef
 * keeps the stage-0 object on its original 8 MiB default. */
#ifndef RING_BUFFER_BYTES
#define RING_BUFFER_BYTES 8388608
#endif
#define STAGE1_RING_BUFFER_BYTES 67108864
#define RING_BUFFER_BYTES_MAX 268435456

/* bpf_ringbuf_reserve() requires a compile-time constant size
 * (ARG_CONST_ALLOC_SIZE_OR_ZERO). Two constant reservation sizes cover the
 * realistic cases:
 *
 *   - frames up to CAPTURE_INLINE_BYTES use a 2 KiB slot, so an 8 MiB ring
 *     buffer holds about 4000 records and a normal burst does not overflow;
 *   - larger frames (jumbo / unusual MTU) use a maximum-size slot. Those are
 *     rare, so the lower slot count is acceptable.
 *
 * The copy length stays `cap_len`; the verifier accepts a bounded variable
 * length for bpf_xdp_load_bytes() as long as it is provably within the chosen
 * reservation. `small_len` is independently clamped to CAPTURE_INLINE_BYTES,
 * and the `cap_len > CAPTURE_INLINE_BYTES` branch narrows `cap_len` as well;
 * the large path is bounded by the earlier MAX_CAPTURE_BYTES clamp. */
#define CAPTURE_INLINE_BYTES 2048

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

/* Rust generates `RECORD_HEADER_LEN` from this value (src/build.rs); the
 * assertion fails the C build if the packed layout ever changes. */
#define RECORD_HEADER_BYTES 16
_Static_assert(sizeof(struct record_hdr) == RECORD_HEADER_BYTES,
               "record_hdr layout changed; update RECORD_HEADER_BYTES");

#define SUBMIT_CAPTURE(bucket, len)                                           \
    do {                                                                      \
        struct record_hdr *rec = bpf_ringbuf_reserve(                          \
            &events, sizeof(struct record_hdr) + (bucket), 0);                \
        if (!rec) {                                                           \
            /* The copy is dropped; the original packet is still passed. */   \
            count_drop();                                                     \
            return XDP_PASS;                                                  \
        }                                                                     \
        rec->ts_ns = bpf_ktime_get_ns();                                      \
        rec->cap_len = (__u32)(len);                                          \
        rec->orig_len = (__u32)pkt_len;                                       \
        void *payload =                                                       \
            (void *)((unsigned long)rec + sizeof(struct record_hdr));         \
        long copied = bpf_xdp_load_bytes(ctx, 0, payload, (__u32)(len));      \
        if (copied < 0) {                                                     \
            bpf_ringbuf_discard(rec, 0);                                      \
            count_drop();                                                     \
            return XDP_PASS;                                                  \
        }                                                                     \
        bpf_ringbuf_submit(rec, 0);                                           \
        return XDP_PASS;                                                      \
    } while (0)

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, RING_BUFFER_BYTES);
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

static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static void (*bpf_ringbuf_discard)(void *data, __u64 flags) = (void *)133;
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

    __u64 pkt_len = (__u64)(data_end - data);

    __u32 key = 0;
    __u64 snaplen = DEFAULT_SNAPLEN;
    __u32 *configured = bpf_map_lookup_elem(&config, &key);
    if (configured)
        snaplen = (__u64)*configured;
    if (snaplen == 0 || snaplen > MAX_CAPTURE_BYTES)
        snaplen = DEFAULT_SNAPLEN;

    /* Keep the length logic in 64-bit registers so clang does not introduce
     * separate 32-bit zero-extension copies for the comparison and the helper
     * argument; the verifier must see the clamp apply to the value that is
     * actually passed to bpf_xdp_load_bytes(). */
    __u64 cap_len = snaplen;
    if (cap_len > pkt_len)
        cap_len = pkt_len;
    if (cap_len > MAX_CAPTURE_BYTES)
        cap_len = MAX_CAPTURE_BYTES;
    if (cap_len == 0)
        return XDP_PASS;

    __u64 small_len = cap_len;
    if (small_len > CAPTURE_INLINE_BYTES)
        small_len = CAPTURE_INLINE_BYTES;

    if (cap_len > CAPTURE_INLINE_BYTES)
        SUBMIT_CAPTURE(MAX_CAPTURE_BYTES, cap_len);
    SUBMIT_CAPTURE(CAPTURE_INLINE_BYTES, small_len);
}

char _license[] SEC("license") = "Dual BSD/GPL";
