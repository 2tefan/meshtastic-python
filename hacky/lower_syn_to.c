// set_syn_rto.bpf.c
#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define AF_INET 2

#ifndef HZ
#define HZ 1000
#endif

#define INITIAL_RTO_SEC 20

SEC("sockops")
int set_syn_rto(struct bpf_sock_ops *skops)
{
    __u32 dst;

    if (skops->op != BPF_SOCK_OPS_TIMEOUT_INIT)
        return 1;

    if (skops->family != AF_INET) {
        skops->reply = -1;
        return 1;
    }

    /*
     * remote_ip4 is network byte order.
     * Convert to host order, then match 10.115.0.0/16.
     */
    dst = bpf_ntohl(skops->remote_ip4);

    if ((dst & 0xffff0000) == 0x0a730000) {
        skops->reply = INITIAL_RTO_SEC * HZ;
        return 1;
    }

    /* Use normal Linux default everywhere else. */
    skops->reply = -1;
    return 1;
}

char LICENSE[] SEC("license") = "GPL";

