# eBPF Runtime Threat Detection & Prevention (Web Security Lab)

A local Python + eBPF (BCC) security lab that demonstrates runtime detection and
prevention of a command-injection attempt against an intentionally vulnerable
HTTP server. The eBPF program monitors the
`syscalls:sys_enter_execve` tracepoint and looks for a direct child of the web
server attempting to execute `/bin/sh` or `/bin/bash`.

> **Safety:** Run this lab only inside a disposable Kali Linux or Ubuntu VM that
> you own. The web server intentionally uses `shell=True` and is vulnerable.
> It binds to `127.0.0.1` only and should not be exposed to a network.

## Files

| File | Description |
|---|---|
| `vuln_webapp.py` | Local HTTP server with an intentionally vulnerable `/ping?host=...` endpoint. |
| `exploit.py` | Sends a local command-injection test payload to the server. |
| `ebpf_defender.py` | BCC/eBPF monitor with `detect` and `prevent` modes. |

## Requirements

- Kali Linux or Ubuntu running in a local virtual machine.
- A Linux kernel with the required tracepoint and BPF features.
- Python 3.
- BCC Python bindings and matching kernel headers.
- Root privileges to load the eBPF program.

Install dependencies:

```bash
sudo apt update
sudo apt install -y python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
```

If the package manager cannot find matching headers, install the headers package
provided for your running kernel/distribution, then reboot into that kernel.

## Run the lab

Open three terminal windows in the project directory.

### 1. Start the vulnerable web server

In Terminal 1:

```bash
python3 vuln_webapp.py
```

The server prints its process ID (PID). Keep this terminal open and copy the PID.

### 2. Demonstrate the vulnerability without the defender

In Terminal 2:

```bash
python3 exploit.py
```

In the unprotected demonstration, the injected commands may execute as part of
the shell command started by the web server. The output can include the result
of `id` and the first lines of `/etc/passwd`.

### 3. Run detection mode

In Terminal 3, replace `SERVER_PID` with the PID printed by the server:

```bash
sudo python3 ebpf_defender.py SERVER_PID detect
```

Run the exploit again from Terminal 2:

```bash
python3 exploit.py
```

The defender should print an alert when the web server's direct child attempts
to execute `/bin/sh` or `/bin/bash`. Detection mode does not intentionally kill
the shell.

Stop the defender with `Ctrl+C`.

### 4. Run prevention mode

In Terminal 3:

```bash
sudo python3 ebpf_defender.py SERVER_PID prevent
```

Run the exploit again:

```bash
python3 exploit.py
```

If the running kernel supports the `bpf_send_signal` helper and the signal is
delivered as expected, the shell process is killed. The server may report a
failed command with exit code `-9` (SIGKILL).

Stop the defender with `Ctrl+C` when finished.

## Important implementation notes and limitations

- The eBPF program filters on the **direct parent PID** of the process entering
  `execve`. This matches the shell spawned directly by this lab's Python web
  server. It does not automatically monitor every descendant process.
- The program matches the exact executable paths `/bin/sh` and `/bin/bash`.
  Other shells, alternate paths, or execution techniques are outside this
  demonstration's coverage.
- The `prevent` mode depends on kernel support for `bpf_send_signal`. Older
  kernels may reject the program or lack the helper.
- BCC, kernel headers, kernel configuration, and permissions must be compatible.
  A failure to compile or attach is an environment issue to investigate, not
  proof that an attack was blocked.
- This is an educational proof of concept, not a production web application
  security control.

## Troubleshooting

**`ModuleNotFoundError: No module named 'bcc'`**

Install `python3-bpfcc` and run the script with the system Python that can see
the distribution's BCC package.

**Kernel headers or compilation errors**

Install headers matching `uname -r`, verify that the VM is booted into that
kernel, and retry.

**`Operation not permitted`**

Run the defender with `sudo` and verify that the VM/kernel permits BPF
program loading.

**No alert appears**

Confirm that the server PID is current, the server is still running, the
payload reaches `127.0.0.1:8080`, and the kernel tracepoint is available.

**The server PID changed**

If the server is restarted, use its new PID when starting the defender.

## Disclaimer

This repository is intentionally vulnerable and intended only for controlled,
local educational testing. Do not deploy the vulnerable server or test the
payload against systems you do not own or have explicit permission to assess.
