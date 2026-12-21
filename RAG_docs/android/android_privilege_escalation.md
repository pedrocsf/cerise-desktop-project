# Android Local Privilege Escalation and Root Abuse (`android_privilege_escalation`)

Script Objective
Detects unauthorized privilege transitions to `uid=0` (`commit_creds` kernel hook), capability elevation (`capset`), probing or execution of `su`/`magisk` binaries, kernel module loading attempts, and SELinux policy denials (`avc: denied`) triggered by untrusted user applications.

Anomaly Patterns
- Any process starting with `uid >= 10000` (untrusted app) transitioning to `uid=0` via `commit_creds` (`ROOT_TRANSITION`), regardless of whether the transition occurs through `su` or a local kernel exploit.
- Repeated probing or opening of `/system/bin/su`, `/system/xbin/su`, `/sbin/su`, or `magisk` binaries (`SENSITIVE_PATH_WRITE` / `SENSITIVE_PATH`).
- SELinux `avc: denied` audit entries (`SELINUX_DENIAL`) showing an `untrusted_app` domain attempting to read/write privileged system files, sockets, or kernel interfaces (`su_exec`, `system_file`, `device`).
- Attempts to load kernel modules (`init_module`/`finit_module`) or remount `/system` or `/vendor` read-write.

Normal Patterns (Common False Positives)
- Authorized `adb root` or system boot initialization by `init` (`pid=1`) and `adbd` during non-detonation setup before `T0`.
- Root-checker utility apps performing read-only existence checks (`stat`/`access`) on `su` paths without gaining root or running exploits.

Base Criticality Level
5 (Critical) for any confirmed `uid >= 10000 -> uid=0` transition or kernel exploit chain; 3 (Medium) for isolated `su` path probing or single benign SELinux denial; 4 (High) for repeated SELinux denials paired with native execution.

Suggested Correlation
- Correlate `android_exec_priv` (`ROOT_TRANSITION`) with `android_native_exec_and_injection` (dropped ELF exploit), `android_sys` (`SELINUX_DENIAL`), and `android_sensor_tamper` (attempt to disable MalTrace after obtaining root).
