# Android Sensor Tampering and Telemetry Forgery (`android_sensor_tamper`)

Script Objective
Detects defense evasion attempts targeting the MalTrace Android monitoring pipeline, including signals (`SIGKILL`, `SIGTERM`, `SIGSTOP`) sent to `maltrace_android_agent`, missing/dead collector heartbeats (`android_ebpf`, `android_host_net`, `android_sys_audit`, `android_frida_hook`), and authenticated frame verification failures (`bad_mac`, `replay`).

Anomaly Patterns
- A process sending `SIGKILL`, `SIGTERM`, or `SIGSTOP` to a protected MalTrace sensor PID (`SENSOR_TAMPER`).
- Any expected Android sensor (`android_ebpf`, `android_host_net`, `android_sys_audit`) reporting `SENSOR DEAD` (`a=0`), `SENSOR SILENT` (no heartbeat in the batch window), or sequence restarts/gaps (`SENSOR HEALTH WARNING`).
- One or more telemetry frames rejected by the host receiver due to invalid HMAC (`bad_mac`) or counter reuse (`replay`) (`TELEMETRY AUTHENTICATION WARNING`).
- Malware detecting the emulator/Frida environment and attempting to kill tracing daemons or flood the ring buffer (`lost_events`).

Normal Patterns (Common False Positives)
- Planned teardown when the analyst stops the Android emulator or detaches opt-in Frida hooks at the end of a session.
- Transient single heartbeat gap during extreme host CPU saturation without accompanying `SENSOR_TAMPER` or `auth_fail` events.

Base Criticality Level
5 (Critical) for confirmed `SENSOR_TAMPER`, `bad_mac`/`replay` authentication failures, or unexplained `SENSOR DEAD` during detonation; 3 (Medium) for an isolated heartbeat restart without corroborating tampering evidence.

Suggested Correlation
- Correlate `sensor_tamper` / `auth_fail` with `android_privilege_escalation` (root obtained prior to killing the kernel agent) and `android_native_exec_and_injection`.
- When telemetry is degraded (`SENSOR DEAD`/`SILENT` or high `lost_events`) and no other threat is seen, enforce `VERDICT: UNKNOWN` and `CONFIDENCE: LOW`.
