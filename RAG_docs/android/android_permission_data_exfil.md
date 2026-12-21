# Android Sensitive Permission Abuse and Data Exfiltration (`android_permission_data_exfil`)

Script Objective
Identifies real runtime invocation of sensitive Android privacy permissions (`READ_SMS`, `SEND_SMS`, `RECEIVE_SMS`, `READ_CONTACTS`, `READ_CALL_LOG`, `RECORD_AUDIO`, `CAMERA`, `FINE_LOCATION`, `PROJECT_MEDIA`) through privileged `dumpsys appops` state diffs, `ContentResolver` API hooks, and cross-app file access probes.

Anomaly Patterns
- Target APK triggering `READ_SMS`, `READ_CONTACTS`, `READ_CALL_LOG`, `RECORD_AUDIO`, `CAMERA`, or `PROJECT_MEDIA` (`AppOps` delta) without corresponding user-initiated foreground workflow.
- Target APK sending outbound SMS (`SEND_SMS` / `SMS_API_CALL`) to premium-rate numbers, C2 control numbers, or contact lists (SMS worm / toll fraud / OTP theft).
- `ContentResolver.query` accessing `content://sms`, `content://contacts`, or `content://call_log` followed within seconds by outbound external network traffic from the same UID.
- Cross-app file reads targeting `/data/data/<other_pkg>` or reading sensitive device/account files.

Normal Patterns (Common False Positives)
- Built-in messaging, dialer, camera, and launcher apps (`com.android.messaging`, `com.android.dialer`, `com.android.camera2`) observed in the clean baseline.
- User-authorized permission usage matching the explicit documented purpose of a benign app during interactive testing.

Base Criticality Level
4 (High) for unauthorized SMS/contacts/audio/screen capture access by a target app; 5 (Critical) when correlated with outbound C2 exfiltration (`android_c2_network`) or silent SMS sending (`SEND_SMS`).

Suggested Correlation
- Correlate `android_sys` (`appop_used`: `SMS_EXFIL_OR_SEND`, `SCREEN_CAPTURE_ABUSE`, `SENSITIVE_APPOP`) with `android_c2_network` (same UID transmitting data shortly after access).
- Correlate with `android_binder_anomaly` and `android_accessibility_abuse` for spyware/stalkerware and OTP stealers.
