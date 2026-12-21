# Android Suspicious Network and C2 Activity (`android_c2_network`)

Script Objective
Tracks outbound network connections, listening sockets, DNS proxy requests (`/dev/socket/dnsproxyd`), and host-captured packets (DNS queries/responses, TLS ClientHello SNI, HTTP Host/URI) deterministically attributed to Android applications by kernel `UID -> package_name` mapping.

Anomaly Patterns
- Target APK (`uid >= 10000`) initiating TCP/UDP connections to external public IPs, non-standard ports, raw IP literals without DNS, or newly registered / malicious domains identified via TLS SNI or DNS correlation.
- Periodic beaconing or repeated failed connection/DNS attempts to the same C2 domain in offline/isolated detonation mode (visible through `and_dns_proxy` and host PCAP SYN/DNS attempts).
- Opening a listening TCP socket (`and_listen`) inside an untrusted user application (backdoor, proxy botnet, or local C2 relay).
- Plaintext HTTP POST requests carrying device identifiers, SMS data, or encrypted blobs to external infrastructure, or connections flagged as `suspicious`/`malicious` by External Search (AbuseIPDB/VirusTotal).

Normal Patterns (Common False Positives)
- Connections from Android OS services (`android.uid.system`, `netd`) to benign AOSP/Google connectivity endpoints (`connectivitycheck.gstatic.com`, `time.android.com`, `clients3.google.com`) seen in the clean baseline.
- Legitimate CDN/API traffic from benign apps during normal interactive browsing when matched to the app's documented domain.

Base Criticality Level
3 (Medium) for unexplained external connections or unverified domains; 4 (High) for C2 beaconing, listening backdoor ports, or correlation with sensitive data access; 5 (Critical) when External Search confirms malicious reputation or active data exfiltration occurs.

Suggested Correlation
- Correlate `android_net_conn` (`kernel_ebpf`, `attr=direct_uid`) with `android_host_net` (`host_net`, `attr=sni_ip_match` / `attr=dns_ip_corr`) to establish full `package_name -> domain -> dst_ip:port` provenance.
- Correlate with `android_dynamic_code_loading` (stage-2 payload download) and `android_permission_data_exfil` (exfiltration immediately after `READ_SMS`/`READ_CONTACTS`).
