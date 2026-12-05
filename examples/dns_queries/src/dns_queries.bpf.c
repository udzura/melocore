#include "../../ip_packet.h"
#include <linux/in.h>
#include <linux/udp.h>

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
} events SEC(".maps");

/* First DNS question: header + longest wire-format name + QTYPE/QCLASS. */
struct dns_event {
    __u16 captured;
    __u8 version;
    __u8 destination[16];
    __u8 message[12 + 255 + 4];
};

/* Retain the ring buffer record layout in BTF for melocore gen. */
struct dns_event *dns_event_type __attribute__((used));

SEC("tcx/egress")
int observe_query(struct __sk_buff *skb)
{
    struct ip_packet ip = {};
    struct udphdr udp;
    if (!read_ip(skb, &ip) || ip.protocol != IPPROTO_UDP ||
        bpf_skb_load_bytes(skb, ip.transport_offset, &udp, sizeof(udp)) ||
        udp.dest != bpf_htons(53))
        return TCX_NEXT;
    __u16 len = bpf_ntohs(udp.len);
    if (len < sizeof(udp) + 12 || len > ip.transport_len)
        return TCX_NEXT;

    __u32 pos = ip.transport_offset + sizeof(udp);
    __u8 header[6];
    if (bpf_skb_load_bytes(skb, pos, header, sizeof(header)) ||
        (header[2] & 0x80) || !(header[4] | header[5]))
        return TCX_NEXT;

    struct dns_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (event) {
        __builtin_memset(event, 0, sizeof(*event));
        __u32 captured = len - sizeof(udp);
        if (captured > sizeof(event->message))
            captured = sizeof(event->message);
        event->captured = captured;
        event->version = ip.version;
        __builtin_memcpy(event->destination, ip.destination, 16);
        if (bpf_skb_load_bytes(skb, pos, event->message, captured))
            bpf_ringbuf_discard(event, 0);
        else
            bpf_ringbuf_submit(event, 0);
    }
    return TCX_NEXT;
}

char LICENSE[] SEC("license") = "GPL";
