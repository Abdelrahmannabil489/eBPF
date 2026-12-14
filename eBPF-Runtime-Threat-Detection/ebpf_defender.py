from bcc import BPF
import sys

# Usage: sudo python3 ebpf_defender.py <SERVER_PID> <detect|prevent>
if len(sys.argv) != 3 or sys.argv[2] not in ("detect", "prevent"):
    print("Usage: sudo python3 ebpf_defender.py <WEB_SERVER_PID> <detect|prevent>")
    sys.exit(1)

try:
    target_pid = int(sys.argv[1])
    if target_pid <= 0:
        raise ValueError
except ValueError:
    print("[!] SERVER_PID must be a positive integer.")
    sys.exit(1)

prevent_mode = 1 if sys.argv[2] == "prevent" else 0

# This lab watches direct child processes of the web server and looks
# specifically for /bin/sh or /bin/bash execution.
bpf_program = f"""
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct event_t {{
    u32 pid;
    u32 ppid;
    u32 uid;
    char comm[TASK_COMM_LEN];
    char filename[128];
    int blocked;
}};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    u32 ppid = task->real_parent->tgid;

    // Only inspect processes whose direct parent is the selected web server.
    if (ppid != {target_pid}) {{
        return 0;
    }}

    struct event_t data = {{}};
    data.pid = bpf_get_current_pid_tgid() >> 32;
    data.ppid = ppid;
    data.uid = (u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    bpf_probe_read_user_str(
        &data.filename, sizeof(data.filename), args->filename
    );

    // Match only the exact shell paths used by this lab.
    int is_shell =
        (data.filename[0] == '/' &&
         data.filename[1] == 'b' &&
         data.filename[2] == 'i' &&
         data.filename[3] == 'n' &&
         data.filename[4] == '/' &&
         data.filename[5] == 's' &&
         data.filename[6] == 'h' &&
         data.filename[7] == '\\0')
        ||
        (data.filename[0] == '/' &&
         data.filename[1] == 'b' &&
         data.filename[2] == 'i' &&
         data.filename[3] == 'n' &&
         data.filename[4] == '/' &&
         data.filename[5] == 'b' &&
         data.filename[6] == 'a' &&
         data.filename[7] == 's' &&
         data.filename[8] == 'h' &&
         data.filename[9] == '\\0');

    if (is_shell) {{
        if ({prevent_mode} == 1) {{
            // Requires kernel support for the bpf_send_signal helper.
            bpf_send_signal(9);
            data.blocked = 1;
        }} else {{
            data.blocked = 0;
        }}

        events.perf_submit(args, &data, sizeof(data));
    }}

    return 0;
}}
"""

print("[*] Compiling and loading eBPF program...")
try:
    b = BPF(text=bpf_program)
except Exception as exc:
    print(f"[!] Could not load eBPF program: {exc}")
    print("[!] Check BCC, kernel headers, tracepoint availability, and kernel support.")
    sys.exit(1)

mode_label = "PREVENTION (SIGKILL)" if prevent_mode else "DETECTION ONLY (ALERT)"
print("[*] Hook attached to tracepoint:syscalls:sys_enter_execve")
print(f"[*] Watching web server PID: {target_pid} | Mode: {mode_label}")
print("[*] Press Ctrl+C to detach.\n")


def handle_event(cpu, data, size):
    event = b["events"].event(data)
    status = "BLOCKED (SIGKILL requested)" if event.blocked else "ALERT ONLY (allowed)"
    filename = event.filename.decode(errors="replace").split("\\0", 1)[0]
    print(
        f"[{status}] PPID={event.ppid} -> Child PID={event.pid} "
        f"| UID={event.uid} | Exec={filename}"
    )


b["events"].open_perf_buffer(handle_event)

try:
    while True:
        b.perf_buffer_poll()
except KeyboardInterrupt:
    print("\n[*] Detaching eBPF program and exiting...")
