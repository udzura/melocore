#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct file {
    unsigned int f_flags;
} __attribute__((preserve_access_index));

const volatile __u32 target_tgid = 0;

SEC("lsm/file_open")
int BPF_PROG(deny_write_open, struct file *file, int ret)
{
    // Preserve a denial from an earlier BPF LSM program.
    if (ret || !target_tgid || (bpf_get_current_pid_tgid() >> 32) != target_tgid)
        return ret;

    unsigned int mode = file->f_flags & O_ACCMODE;
    if (mode == O_WRONLY || mode == O_RDWR)
        return -EACCES;
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
