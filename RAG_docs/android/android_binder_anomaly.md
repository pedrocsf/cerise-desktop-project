# Android Binder IPC Anomaly (`android_binder_anomaly`)

Script Objective
Monitors kernel-level Android Binder IPC transactions (`tracepoint:binder:binder_transaction`) initiated by user applications (`uid >= 10000`) targeting privileged system services (`system_server`, `com.android.phone`, `mediaserver`, `netd`, `servicemanager`).

Anomaly Patterns
- High-frequency bursts of Binder transactions from a target APK (`uid >= 10000`) to telephony (`com.android.phone`), media (`mediaserver`), or `system_server` outside the clean baseline.
- Binder transactions from a non-interactive background app coinciding with `AppOps` activations (`READ_SMS`, `SEND_SMS`, `RECORD_AUDIO`, `CAMERA`, `READ_CONTACTS`) or SELinux `avc: denied` errors.
- Repeated Binder IPC probing against `servicemanager` or `system_server` paired with `ptrace`, native code execution, or privilege escalation attempts.

Normal Patterns (Common False Positives)
- Routine Binder transactions during app launch, Activity lifecycle transitions, window rendering, and system services already recorded in the clean baseline.
- Standard framework calls by `system_server`, `com.android.systemui`, and Google Play Services background sync.

Base Criticality Level
2 (Low) when observed in isolation without corroborating sensitive AppOps or C2 signals; 3 (Medium) when anomalous bursts target telephony/media services; 4 (High) when paired with unauthorized permission abuse or privilege escalation.

Suggested Correlation
- Correlate `android_binder_ipc` bursts with `android_permission_data_exfil` (`AppOps` deltas) to confirm which high-level Android service API was invoked.
- Correlate with `android_c2_network` to detect data harvested via Binder immediately exfiltrated over TCP/TLS.
