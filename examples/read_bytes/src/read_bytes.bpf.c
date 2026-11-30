#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct file;
const volatile __u32 target_tgid = 0;

enum metric { REQUESTED, RETURNED, ERRORS, METRICS };

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, METRICS);
    __type(key, __u32);
    __type(value, __u64);
} totals SEC(".maps");

static __always_inline void add(__u32 metric, __u64 amount)
{
    if ((bpf_get_current_pid_tgid() >> 32) != target_tgid)
        return;
    __u64 *total = bpf_map_lookup_elem(&totals, &metric);
    if (total)
        __sync_fetch_and_add(total, amount);
}

SEC("fentry/vfs_read")
int BPF_PROG(read_entry, struct file *file, char *buf, unsigned long count, __s64 *pos)
{
    add(REQUESTED, count);
    return 0;
}

SEC("fexit/vfs_read")
int BPF_PROG(read_exit, struct file *file, char *buf, unsigned long count, __s64 *pos, long ret)
{
    if (ret < 0)
        add(ERRORS, 1);
    else
        add(RETURNED, ret);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
