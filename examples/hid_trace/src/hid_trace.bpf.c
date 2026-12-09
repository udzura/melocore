#include <linux/bpf.h>
#include <linux/hid.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct hid_bpf_ctx {
    __s32 size;
} __attribute__((preserve_access_index));

struct hid_bpf_ops {
    int hid_id;
    int (*hid_device_event)(struct hid_bpf_ctx *, enum hid_report_type, __u64);
};

extern __u8 *hid_bpf_get_data(struct hid_bpf_ctx *ctx, unsigned int offset,
                              unsigned long size) __ksym;

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 65536);
} reports SEC(".maps");

SEC("struct_ops/hid_device_event")
int BPF_PROG(trace_input, struct hid_bpf_ctx *hid_ctx, enum hid_report_type type)
{
    // Yuuhi::Joystick sends two signed bytes (X, Y) without a report ID.
    if (type != HID_INPUT_REPORT || hid_ctx->size != 2)
        return 0;

    __u8 *data = hid_bpf_get_data(hid_ctx, 0, 2);
    if (data)
        bpf_ringbuf_output(&reports, data, 2, 0);
    return 0;
}

SEC(".struct_ops.link")
struct hid_bpf_ops trace_ops = {
    .hid_device_event = (void *)trace_input,
};

char LICENSE[] SEC("license") = "GPL";
