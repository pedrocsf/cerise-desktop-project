# Android Accessibility Service Abuse (`android_accessibility_abuse`)

Script Objective
Detects unauthorized activation, binding, or misuse of Android Accessibility Services (`BIND_ACCESSIBILITY_SERVICE`), screen overlays (`SYSTEM_ALERT_WINDOW`), and UI automation (`performGlobalAction`, `AccessibilityNodeInfo` scraping) observed through passive `dumpsys accessibility`/`appops` deltas, `logcat` audit events, and optional API hooks.

Anomaly Patterns
- A non-system application (`uid >= 10000`) becomes enabled or bound in `AccessibilityManagerService` shortly after installation or launch.
- Rapid or repeated `SYSTEM_ALERT_WINDOW` / overlay usage combined with `BIND_ACCESSIBILITY_SERVICE` or `AccessibilityService.performGlobalAction` calls (automated button clicking to self-grant permissions, disable Play Protect, or approve bank transfers).
- Accessibility service events correlated with reading credentials/OTPs from banking or authenticator apps or blocking uninstallation screens.
- Simultaneous requests for `REQUEST_INSTALL_PACKAGES` or `BIND_DEVICE_ADMIN` driven by automated UI taps.

Normal Patterns (Common False Positives)
- Built-in Android accessibility services (`com.google.android.marvin.talkback`, `com.android.systemui`) enabled in the clean baseline before detonation.
- Legitimate password managers or screen readers explicitly installed and configured by the user prior to `T0`.

Base Criticality Level
4 (High). Escalate to 5 (Critical) when correlated with active C2 traffic, SMS interception, credential overlay, or automated self-granting of Device Admin / dangerous permissions.

Suggested Correlation
- Correlate `android_sys` (`accessibility_enabled`, `OVERLAY_ABUSE`) with `android_c2_network` (exfiltration of scraped screen text or OTPs).
- Correlate with `android_device_admin_persistence` and `android_permission_data_exfil` (`READ_SMS`, `SEND_SMS`) for classic Android banking trojan kill chains.
