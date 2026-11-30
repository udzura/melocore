#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, __u64);
} exec_by_uid SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int count_exec(void *ctx)
{
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    __u64 *count = bpf_map_lookup_elem(&exec_by_uid, &uid);
    if (!count) {
        __u64 initial = 1;
        if (bpf_map_update_elem(&exec_by_uid, &uid, &initial, BPF_NOEXIST) == 0)
            return 0;
        count = bpf_map_lookup_elem(&exec_by_uid, &uid);
    }
    if (count)
        __sync_fetch_and_add(count, 1);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
