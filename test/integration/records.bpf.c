#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

const volatile __u32 target_tgid = 0;

typedef struct syscall_state {
    __u32 tid;
    __s64 ret;
    __u64 args[6];
    char comm[4];
    __s16 codes[2];
    __u8 bytes[2];
} state_t;

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, state_t);
} inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, state_t);
} latest SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
} events SEC(".maps"), notices SEC(".maps");

struct notice {
    __s8 code;
};
struct notice *notice_type __attribute__((used));

SEC("tracepoint/syscalls/sys_enter_getpgid")
int record_state(void *ctx)
{
    __u64 pid = bpf_get_current_pid_tgid();
    if (pid >> 32 != target_tgid)
        return 0;

    state_t state = {
        .tid = (__u32)pid, .ret = -42, .args = {1, 2, 3, 4, 5, ~0ULL},
        .comm = {'a', 0, 'b', 0}, .codes = {-2, 1}, .bytes = {255, 0},
    };
    __u32 key = 0;
    bpf_map_update_elem(&inflight, &state.tid, &state, BPF_ANY);
    bpf_map_update_elem(&latest, &key, &state, BPF_ANY);
    struct notice notice = { .code = -3 };
    bpf_ringbuf_output(&notices, &notice, sizeof(notice), 0);
    bpf_ringbuf_output(&events, &state, sizeof(state), 0);
    bpf_ringbuf_output(&events, &key, sizeof(key), 0);
    bpf_ringbuf_output(&events, &state, sizeof(state), 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
