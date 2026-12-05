#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct flags {
    unsigned int active : 1;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct flags);
} states SEC(".maps");

char LICENSE[] SEC("license") = "GPL";
