# Android Device Admin and Persistence (`android_device_admin_persistence`)

Script Objective
Detects persistence and anti-removal mechanisms on Android including Device Administrator registration (`BIND_DEVICE_ADMIN`), silent APK installation (`REQUEST_INSTALL_PACKAGES` / `PackageManager` installs), boot receivers (`BOOT_COMPLETED`), and scheduled background jobs/alarms.

Anomaly Patterns
- Target APK activating a `DevicePolicyManager` admin receiver (`DEVICE_ADMIN_ENABLED`) to prevent uninstallation, enforce screen locks, or wipe the device.
- Silent or secondary APK installation (`SILENT_APK_INSTALL`) dropped from `/data/user/0/<pkg>/` or `/sdcard/Download/` during execution.
- Registration of persistent background tasks, boot receivers, or foreground services combined with hidden launcher icons or immediate re-launch loops.

Normal Patterns (Common False Positives)
- Enterprise MDM clients or Find My Device explicitly configured in the clean baseline prior to sample detonation.
- Standard Play Store / system package updates in non-detonation setup sessions.

Base Criticality Level
4 (High). Escalate to 5 (Critical) when combined with screen-locking/ransomware behavior, silent dropper installation, or Accessibility abuse used to approve Device Admin dialogs automatically.

Suggested Correlation
- Correlate `android_sys` (`device_admin_enabled`, `package_install`) with `android_accessibility_abuse` (automated click-through of system confirmation dialogs).
- Correlate with `android_mass_file_ransomware` (locker ransomware combining Device Admin lock with file encryption).
