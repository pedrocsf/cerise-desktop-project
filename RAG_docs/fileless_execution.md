Fact Sheet: fileless_execution
Script Objective

This detection identifies in-memory ("fileless") execution techniques on Linux, covering both anonymous memory-backed file descriptors created via `memfd_create` and direct transitions or allocations of executable memory used by shellcode loaders, in-memory unpackers, and reflective payloads. With these approaches, a program stages or executes code directly in memory without ever persisting an executable binary to disk.

Because the payload never exists as a traditional file on the filesystem, these techniques can bypass many legacy security controls, including file-based antivirus scanning, on-access malware detection, and integrity monitoring solutions. Fileless execution and RWX/executable memory transitions are frequently observed in advanced attacks, red team tooling, crypters/packers, and post-exploitation frameworks aiming to reduce forensic artifacts and increase stealth.

The objective of this script is to detect unexpected or anomalous use of `memfd_create` and executable memory operations that indicate in-memory payload staging and execution. For `memfd_create`, the sensor hooks both the 64-bit (`__x64_sys_memfd_create`) and 32-bit (`__ia32_sys_memfd_create`) syscall entry wrappers, emitting `fm` events consistently across 64-bit and 32-bit processes. In addition, the sensor hooks the kernel LSM entry points `security_file_mprotect` and `security_mmap_file` (covering both 64-bit and 32-bit processes) to emit `mem_exec` events deduplicated once per process (`pid`) and operation type: `op="mprotect"` when a process requests `PROT_EXEC` on a memory region that was previously non-executable (`VM_EXEC` unset), and `op="mmap_rwx"` when a process creates an anonymous mapping (`file == NULL`) with simultaneous write and execute permissions (`PROT_WRITE|PROT_EXEC`).

Anomaly Patterns

Invocation of the `memfd_create` syscall (`fm` events) by 64-bit or 32-bit processes that do not normally require memory-backed executable files, such as web servers, application servers, office-style applications, cron jobs, basic system utilities, or 32-bit compatibility binaries attempting to bypass 64-bit-only syscall monitors.

Processes without a legitimate JIT compiler or dynamic code generator (such as shells, basic system utilities, cron jobs, network-facing daemons, or standalone native binaries) marking previously non-executable memory as executable (`mem_exec` with `op="mprotect"`) or allocating anonymous writable-and-executable memory (`mem_exec` with `op="mmap_rwx"`), which is characteristic of shellcode execution, in-memory unpacking/decryption, or reflective ELF loaders.

A process calling `memfd_create` or triggering `mem_exec` (`mprotect` or `mmap_rwx`) that itself was launched from a suspicious or non-standard location (e.g., `/tmp`, `/dev/shm`, user-writable directories, or container volumes).

Subsequent execution via `execve` or `fexecve` pointing to `/proc/self/fd/<fd>` or `/proc/<pid>/fd/<fd>`, where the referenced file descriptor maps to an anonymous or memory-backed file.

Processes whose executable path (`/proc/<pid>/exe`) resolves to `(deleted)` or an unusual, ephemeral path indicative of in-memory or transient execution.

Short-lived processes that appear, allocate or transition executable memory, execute, and exit rapidly without leaving a corresponding binary on disk.

Multiple stages of `memfd_create` usage in a short timeframe, or a combination of `memfd_create` (`fm`) and `mem_exec` (`mprotect`/`mmap_rwx`) activity in the same process tree, suggesting loader or stager behavior.

Normal Patterns (Common False Positives)

Just-In-Time (JIT) compilers and dynamic code generators routinely trigger `mem_exec` events (`op="mprotect"` when flipping freshly emitted machine code pages from RW to RX, and `op="mmap_rwx"` when allocating anonymous RWX JIT pools). Isolated `mem_exec` events from these legitimate processes should not be treated as malicious without corroborating indicators:

Web browsers and browser engines (such as Firefox, Chromium/Chrome, WebKit, and Electron apps) using JIT compilation, WebAssembly, and memory-backed files for isolation, shared memory, or sandboxed rendering.

Desktop environments and JavaScript-based UI components such as GNOME Shell and GJS (SpiderMonkey JIT), as well as graphics/shader pipelines (e.g., Mesa/LLVM JIT), which routinely invoke `mprotect(..., PROT_EXEC)` or anonymous RWX `mmap` during normal desktop sessions.

Modern language runtimes, virtual machines, and FFI libraries (such as JVM/Java, Node.js/V8, Go, Python with `ctypes`/`libffi`, PyPy, .NET, or Ruby/LuaJIT) that use `memfd_create`, `mprotect` to `PROT_EXEC`, or anonymous RWX mappings internally for JIT compilation, trampoline generation, or sandboxing.

Container runtimes and low-level components (such as runc, Docker, or CRI implementations) that use `memfd_create` for securely passing configuration data or sealing container state.

Audio and multimedia services (e.g., PulseAudio) using shared memory segments for efficient inter-process communication.

systemd and related init components using `memfd_create` for file descriptor passing, service activation, or secure temporary data handling.

Base Criticality Level

4 (High) – While `memfd_create` and executable memory transitions have legitimate and common uses in modern software, they remain core evasion and in-memory execution techniques. `memfd_create` (`fm`) in unexpected application contexts is a strong warning sign of malicious activity. For `mem_exec` (`mprotect` and `mmap_rwx`), baseline noise from browsers, GNOME/GJS, and JIT runtimes is expected on desktop hosts, so `mem_exec` alerts should be weighed carefully against process identity and correlated telemetry before escalating to high-confidence malicious verdicts.

Suggested Correlation

Alerts for fileless execution (`fm` and `mem_exec`) should be analyzed in conjunction with related behavioral signals, as isolated JIT activity is common on desktop systems whereas malicious in-memory execution is rarely used in isolation. Common correlations include:

`network_suspicious` events indicating payload download, external staging, or command-and-control communication prior to or immediately after in-memory execution (`fm` or `mem_exec`).

`suspicious_exec` detections involving unusual process trees, abnormal parent-child relationships, binaries run from `/tmp` or `/dev/shm`, or execution from network-facing services.

Parent processes that are shells, scripting engines, or exposed services (such as apache, nginx, or application servers) spawning processes that invoke `memfd_create`, `mprotect(..., PROT_EXEC)`, or anonymous RWX `mmap`.

Evidence of lateral movement, credential access (`sensitive_file_access`), privilege escalation, or persistence attempts (`persistence_activity`) following the fileless or RWX payload execution.

When correlated with upstream access vectors and downstream impact indicators, `memfd_create` and `mem_exec` usage can provide high-confidence detection of advanced, stealth-focused intrusion activity.