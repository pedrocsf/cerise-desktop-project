# Android Mass File Operations and Mobile Ransomware (`android_mass_file_ransomware`)

Script Objective
Detects high-rate file creation, modification, renaming, or deletion bursts (`>= 40` operations per second per UID) aggregated inside the kernel (`android_mass_file`) across shared external storage (`/sdcard/`, `/data/media/`) and user app directories.

Anomaly Patterns
- A single user application UID performing sustained bursts of write-opens, renames, or unlinks (`MASS_FILE_OPS`) across user photos, documents, or downloads.
- Mass file modification correlated with `javax.crypto.Cipher` activity, `MANAGE_EXTERNAL_STORAGE` / `WRITE_EXTERNAL_STORAGE` usage, ransom note creation, or Device Admin screen locking.
- High-volume `unlinkat` bursts consistent with mobile wiper malware destroying user media.

Normal Patterns (Common False Positives)
- `MediaProvider`, `DownloadProvider`, or cache cleanup performed by system UIDs (`uid < 10000`) or recorded during clean baseline capture.
- Legitimate backup/unzip utilities operating on their own cache directory when explicitly launched for archival tasks.

Base Criticality Level
5 (Critical) when a non-system target app performs unexplained mass writes/renames/deletions across user storage; 4 (High) for anomalous single-window bursts outside the baseline.

Suggested Correlation
- Correlate `android_mass_file` (`MASS_FILE_OPS`) with `android_device_admin_persistence` (locker ransomware) and `android_c2_network` (key exchange or ransom reporting).
- Correlate with optional `android_hook` (`crypto_cipher`) to confirm symmetric/asymmetric encryption during the file burst.
