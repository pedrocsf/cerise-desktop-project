# Android Native Execution, Shell Spawning and Injection (`android_native_exec_and_injection`)

Script Objective
Monitors execution of native binaries and shell interpreters (`security_bprm_check`), process debugging/injection (`security_ptrace_access_check`), and suspicious file-backed RWX memory transitions (`security_file_mprotect`, excluding standard ART JIT anonymous caches) initiated by user applications (`uid >= 10000`).

Anomaly Patterns
- An Android application spawning `/system/bin/sh`, `su`, `pm`, `am`, `settings`, `chmod`, or dropped native ELF binaries inside `/data/user/0/<pkg>/files/` or `/data/local/tmp/` (most benign Android apps run via Zygote fork and rarely call `execve`).
- An application invoking `ptrace` (`PTRACE_INJECT`) on another process or on itself for anti-debugging / native code injection.
- File-backed `mprotect(PROT_WRITE|PROT_EXEC)` (`NON_JIT_RWX`) or `memfd_create` (`MEMFD_EXEC`) used by packed native malware or in-memory ELF loaders.
- `Runtime.exec` or `ProcessBuilder.start` calls observed via optional API hooks (`RUNTIME_EXEC_API`).

Normal Patterns (Common False Positives)
- Android Runtime (`dex2oat`, `zygote64`) and system daemons (`uid < 10000`) executing system utilities during boot or baseline.
- Standard ART JIT compilation using anonymous `[anon:dalvik-jit-code-cache]` memory (filtered out by the kernel sensor).
- Developer terminal emulator apps explicitly designed to run shell commands.

Base Criticality Level
4 (High) for unexpected shell/ELF execution or `ptrace` by a user app; 5 (Critical) when combined with privilege escalation (`su`/`commit_creds`), dropped stage-2 binaries, or C2 communication.

Suggested Correlation
- Correlate `android_exec_priv` (`SUSPICIOUS_EXEC`, `PTRACE_INJECT`, `NON_JIT_RWX`) with `android_privilege_escalation` (root exploit execution) and `android_dynamic_code_loading` (dropped `.so`/ELF).
- Correlate with `android_sys` (`SELINUX_DENIAL`) when an injected or native payload hits SELinux policy boundaries.
