#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

/* Exercise the generated run keyword when .rodata already uses "interface". */
const volatile __u32 interface = 0;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} calls SEC(".maps");

SEC("tcx/egress")
int observe(struct __sk_buff *skb)
{
    return TCX_NEXT;
}

SEC("tracepoint/syscalls/sys_enter_getpgid")
int syscall_entry(void *ctx)
{
    __u32 key = 0;
    if ((bpf_get_current_pid_tgid() >> 32) == interface) {
        __u64 *count = bpf_map_lookup_elem(&calls, &key);
        if (count)
            __sync_fetch_and_add(count, 1);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
