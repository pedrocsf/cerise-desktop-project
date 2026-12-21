# Android Dynamic Code Loading (`android_dynamic_code_loading`)

Script Objective
Detects dynamic loading of executable bytecode (`.dex`, `.jar`, `.apk`, `.oat`) or native libraries (`.so`) outside standard installed APK paths via kernel `security_file_open`, `DexLoadReporter` system logs, and optional `DexClassLoader` / `InMemoryDexClassLoader` API hooks.

Anomaly Patterns
- A target APK writing and subsequently opening or loading a `.dex`, `.jar`, `.apk`, or `.so` file inside `/data/user/0/<pkg>/files/`, `/data/user/0/<pkg>/cache/`, `/sdcard/`, or `/data/local/tmp/`.
- Invocation of `InMemoryDexClassLoader` (fileless bytecode decryption and loading directly from a `ByteBuffer`) or `DexClassLoader` from a writable app directory.
- Dynamic code loading immediately following an external network download or cryptographic decryption (`javax.crypto.Cipher`) routine.

Normal Patterns (Common False Positives)
- Android Runtime (`dex2oat`, `system_server`) loading base APK archives from `/data/app/` or standard framework `.so` libraries from `/system/lib64` and `/apex/`.
- Legitimate dynamic feature modules or WebView/GMS libraries present in the clean baseline.

Base Criticality Level
4 (High) for loading secondary `.dex`/`.so` from writable app/external storage or `InMemoryDexClassLoader`; 5 (Critical) when paired with stage-2 C2 download, privilege escalation, or banking/spyware actions.

Suggested Correlation
- Correlate `android_file_dex` (`DYNAMIC_CODE_LOAD`) with `android_c2_network` (payload fetched from remote host) and `android_native_exec_and_injection` (dropped ELF or RWX memory mapping).
- Correlate kernel `and_file` with `android_sys` (`dex_load_report`) and optional `android_hook` (`dex_class_loader` / `in_memory_dex`) for high-confidence confirmation.
