#ifndef MELOCORE_EXAMPLE_IP_PACKET_H
#define MELOCORE_EXAMPLE_IP_PACKET_H

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

struct ip_packet {
    __u32 transport_offset;
    __u16 transport_len;
    __u8 version;
    __u8 protocol;
    __u8 destination[16];
};

/* Ethernet (including Linux loopback), up to two VLAN tags. Skip fragments
 * and IPv6 extension headers. skb_load_bytes also handles non-linear skbs. */
static __always_inline int read_ip(struct __sk_buff *skb, struct ip_packet *out)
{
    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, 0, &eth, sizeof(eth)))
        return 0;
    __be16 type = eth.h_proto;
    __u32 pos = sizeof(eth);
#pragma unroll
    for (int i = 0; i < 2; i++) {
        if (type != bpf_htons(ETH_P_8021Q) && type != bpf_htons(ETH_P_8021AD))
            break;
        if (bpf_skb_load_bytes(skb, pos + 2, &type, sizeof(type)))
            return 0;
        pos += 4;
    }
    if (type == bpf_htons(ETH_P_IP)) {
        struct iphdr ip;
        if (bpf_skb_load_bytes(skb, pos, &ip, sizeof(ip)) ||
            ip.version != 4 || ip.ihl < 5 || (ip.frag_off & bpf_htons(0x3fff)))
            return 0;
        __u16 total = bpf_ntohs(ip.tot_len);
        __u32 header = ip.ihl * 4;
        if (total < header || pos + total > skb->len)
            return 0;
        out->version = 4;
        out->protocol = ip.protocol;
        out->transport_offset = pos + header;
        out->transport_len = total - header;
        __builtin_memcpy(out->destination, &ip.daddr, 4);
    } else if (type == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr ip;
        if (bpf_skb_load_bytes(skb, pos, &ip, sizeof(ip)) || ip.version != 6)
            return 0;
        out->version = 6;
        out->protocol = ip.nexthdr;
        out->transport_offset = pos + sizeof(ip);
        out->transport_len = bpf_ntohs(ip.payload_len);
        if (out->transport_offset + out->transport_len > skb->len)
            return 0;
        __builtin_memcpy(out->destination, &ip.daddr, 16);
    } else {
        return 0;
    }
    return 1;
}
#endif
