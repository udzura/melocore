#include <linux/bpf.h>
#include <linux/errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct task_struct;
const volatile __u32 target_tgid = 0;

SEC("fmod_ret/security_task_getpgid")
int BPF_PROG(deny_getpgid, struct task_struct *task, int ret)
{
    if (ret || !target_tgid || (bpf_get_current_pid_tgid() >> 32) != target_tgid)
        return ret;

    return -EPERM;
}

char LICENSE[] SEC("license") = "GPL";
