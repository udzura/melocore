#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

const volatile __u32 target_tgid = 0;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} hits SEC(".maps");

static __always_inline int record(__u32 key)
{
    if (bpf_get_current_pid_tgid() >> 32 == target_tgid) {
        __u64 *value = bpf_map_lookup_elem(&hits, &key);
        if (value)
            __sync_fetch_and_add(value, 1);
    }
    return 0;
}

SEC("kprobe/vfs_read")
int read_entry(void *ctx)
{
    return record(0);
}

SEC("kretprobe/vfs_read")
int read_return(void *ctx)
{
    return record(1);
}

char LICENSE[] SEC("license") = "GPL";
