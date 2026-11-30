#include "../../ip_packet.h"
#include <linux/in.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} echoes SEC(".maps");

SEC("tcx/ingress")
int count_echo(struct __sk_buff *skb)
{
    struct ip_packet ip = {};
    __u8 echo[2]; /* type and code */
    if (!read_ip(skb, &ip) || ip.transport_len < 8 ||
        bpf_skb_load_bytes(skb, ip.transport_offset, echo, sizeof(echo)) || echo[1])
        return TCX_NEXT;

    __u32 key;
    if (ip.version == 4 && ip.protocol == IPPROTO_ICMP && (echo[0] == 8 || echo[0] == 0))
        key = echo[0] == 0;
    else if (ip.version == 6 && ip.protocol == IPPROTO_ICMPV6 && (echo[0] == 128 || echo[0] == 129))
        key = echo[0] == 129;
    else
        return TCX_NEXT;

    __u64 *count = bpf_map_lookup_elem(&echoes, &key);
    if (count)
        __sync_fetch_and_add(count, 1);
    return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
