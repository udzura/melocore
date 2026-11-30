#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

const volatile __u32 target_tgid = 0;

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
} events SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_getpgid")
int emit_records(void *ctx)
{
    if (bpf_get_current_pid_tgid() >> 32 != target_tgid)
        return 0;

    unsigned char first[] = { 0, 0xff, 1, 0 };
    unsigned char second[] = { 2, 0 };
    bpf_ringbuf_output(&events, first, sizeof(first), 0);
    bpf_ringbuf_output(&events, second, sizeof(second), 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
