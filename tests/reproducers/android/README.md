# Android Benign Reproducer APK (`com.maltrace.reproducer`)

Aplicativo Android sintético e benigno para validar de ponta a ponta os sensores do MalTrace (triagem estática, eBPF CO-RE, PCAP/DNS/SNI no host, auditoria passiva `AppOps`/`dumpsys`/`logcat` e hooks opt-in Frida) sem usar malware real.

## Compilação offline (sem Gradle)

```bash
bash tests/reproducers/android/build_repro_apk.sh /tmp/maltrace_reproducer.apk
```

Usa apenas o Android SDK local (`aapt2`, `d8`, `zipalign`, `apksigner`, `android.jar`) e `javac`/`keytool`.

## Gatilhos suportados (via `adb shell am start`)

| Ação (`--es action <nome>`) | Comportamento benigno | Sensores exercitados |
|---|---|---|
| `dns` | Resolve `repro-c2.maltrace.invalid` | `android_net_conn` (`dnsproxyd`), `android_host_net` (DNS) |
| `tcp` | Tenta conectar em `198.51.100.47:4444` (RFC 5737 TEST-NET-2) | `android_net_conn` (`EXTERNAL_DEST`), `android_host_net` (TCP SYN) |
| `dex` | Grava e abre `repro_payload.dex` em `getFilesDir()` | `android_file_dex` (`DYNAMIC_CODE_LOAD`) |
| `mass_file` | Cria e apaga 55 arquivos temporários no próprio `getCacheDir()` | `android_mass_file` (`MASS_FILE_OPS`) |
| `exec` | Executa `/system/bin/id` via `Runtime.exec` | `android_exec_priv` (`SUSPICIOUS_PATH`), `android_frida_hook` (`RUNTIME_EXEC_API`, se ativo) |
| `all` | Dispara todos os gatilhos acima em sequência | Todos os canais |
