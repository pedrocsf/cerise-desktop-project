import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess
import tempfile
import unittest
import zipfile

from android_sandbox.data.adb_control_gateway import parse_kernel_config_flags, parse_packages_list_text
from android_sandbox.data.apk_static_inspector import ApkStaticInspector
from android_sandbox.data.avd_emulator_gateway import build_emulator_command
from android_sandbox.data.ebpf_transport_gateway import (
    AuthenticatedFrameDecoder,
    build_remote_agent_command,
    derive_session_keys,
    enrich_kernel_event_package,
    feed_kernel_network_correlation,
    parse_ldd_library_paths,
)
from android_sandbox.data.framework_audit_collector import (
    diff_appops_snapshots,
    parse_appops_snapshot,
    parse_device_admins,
    parse_enabled_accessibility,
    parse_logcat_line,
)
from android_sandbox.data.frida_hook_collector import parse_frida_hook_line
from android_sandbox.data.host_pcap_collector import (
    build_network_event_json,
    parse_pcap_bytes,
)
from android_sandbox.domain.entities import AndroidVmConfig, NETWORK_POLICY_ISOLATED
from android_sandbox.domain.use_cases.collect_telemetry import (
    CorrelateAndroidTelemetryUseCase,
    NetworkUidObservation,
    UidPackageRegistry,
)


def _eth_ipv4_frame(proto: int, src_ip: str, dst_ip: str, l4: bytes) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66" + struct.pack("!H", 0x0800)
    total_len = 20 + len(l4)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + l4


def _udp_segment(src_port: int, dst_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def _tcp_segment(src_port: int, dst_port: int, flags: int, payload: bytes) -> bytes:
    return struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 0, (5 << 4), flags, 65535, 0, 0) + payload


def _dns_response_payload(domain: str, ip_str: str) -> bytes:
    qname = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.split(".")) + b"\x00"
    hdr = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    question = qname + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip_str)
    return hdr + question + answer


def _tls_client_hello_with_sni(hostname: str) -> bytes:
    host_b = hostname.encode("ascii")
    sni_list = struct.pack("!BH", 0, len(host_b)) + host_b
    sni_ext = struct.pack("!HHH", 0x0000, len(sni_list) + 2, len(sni_list)) + sni_list
    body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(sni_ext))
        + sni_ext
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _wrap_pcap(frames):
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts_sec, frame in frames:
        out.extend(struct.pack("<IIII", ts_sec, 0, len(frame), len(frame)))
        out.extend(frame)
    return bytes(out)


class AndroidDataTests(unittest.TestCase):
    def test_apk_static_inspector_fallback_and_abi_warning(self):
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tmp:
            path = tmp.name
        try:
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr(
                    "AndroidManifest.xml",
                    "com.evil.banker android.permission.READ_SMS android.permission.BIND_ACCESSIBILITY_SERVICE",
                )
                zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELFdummy")
                zf.writestr("META-INF/CERT.RSA", b"fake-cert-bytes")
            profile = ApkStaticInspector().inspect(path, avd_abi="x86_64")
            self.assertEqual(profile.package_name, "com.evil.banker")
            self.assertIn("android.permission.READ_SMS", profile.dangerous_permissions)
            self.assertEqual(profile.native_abis, ("arm64-v8a",))
            self.assertTrue(any("ARM-only" in w for w in profile.abi_warnings))
            self.assertEqual(len(profile.sha256), 64)
            self.assertEqual(len(profile.signing_cert_sha256), 64)
        finally:
            os.unlink(path)

    def test_host_pcap_parses_dns_and_tls_sni_and_correlates_uid(self):
        dns_frame = _eth_ipv4_frame(17, "10.0.2.3", "10.0.2.15", _udp_segment(53, 51234, _dns_response_payload("c2.banker.test", "185.220.101.47")))
        tls_frame = _eth_ipv4_frame(6, "10.0.2.15", "185.220.101.47", _tcp_segment(49152, 443, 0x18, _tls_client_hello_with_sni("c2.banker.test")))
        pcap_data = _wrap_pcap([(1700000100, dns_frame), (1700000101, tls_frame)])

        packets = parse_pcap_bytes(pcap_data)
        self.assertEqual(len(packets), 2)
        self.assertTrue(packets[0].dns_is_response)
        self.assertEqual(packets[0].dns_answers, (("c2.banker.test", "185.220.101.47"),))
        self.assertEqual(packets[1].tls_sni, "c2.banker.test")

        registry = UidPackageRegistry()
        registry.update({10199: "com.evil.banker"})
        correlator = CorrelateAndroidTelemetryUseCase(registry)
        correlator.record_kernel_connection(
            NetworkUidObservation(uid=10199, pid=4400, dst_ip="185.220.101.47", dst_port=443, timestamp=1700000101.0)
        )
        build_network_event_json(packets[0], 1, correlator)
        tls_json = json.loads(build_network_event_json(packets[1], 2, correlator))
        self.assertEqual(tls_json["process"]["name"], "com.evil.banker")
        self.assertEqual(tls_json["process"]["username"], 10199)
        self.assertEqual(tls_json["tls"]["sni"], "c2.banker.test")
        self.assertEqual(tls_json["attribution"], "sni_ip_match")

    def test_framework_audit_appops_diff_and_logcat_parser(self):
        before = """
        Package com.evil.banker:
          READ_SMS: allow
        """
        after = """
        Package com.evil.banker:
          READ_SMS: allow; time=+2s100ms ago
          SEND_SMS: allow
            Access: [top-s] 2026-12-11 14:00:00.000
        """
        diff = diff_appops_snapshots(parse_appops_snapshot(before), parse_appops_snapshot(after))
        self.assertEqual(len(diff), 2)
        self.assertEqual(diff[0][0], "com.evil.banker")
        self.assertEqual({item[1] for item in diff}, {"READ_SMS", "SEND_SMS"})

        acc = parse_enabled_accessibility("Enabled services:{com.evil.banker/.AccService}")
        self.assertEqual(acc, {"com.evil.banker/.AccService"})
        admins = parse_device_admins("Admin: ComponentInfo{com.evil.banker/.AdminReceiver}")
        self.assertEqual(admins, {"com.evil.banker/.AdminReceiver"})

        log_evt = parse_logcat_line(
            "1700000105.500  1234  1234 W auditd  : avc: denied { read } scontext=u:r:untrusted_app:s0 tcontext=u:object_r:su_exec:s0",
            target_package="com.evil.banker",
        )
        self.assertIsNotNone(log_evt)
        self.assertEqual(log_evt["f"], "SELINUX_DENIAL")

    def test_authenticated_frame_decoder_and_replay_detection(self):
        key_hex = "00112233445566778899aabbccddeeff"
        enc_key, mac_key = derive_session_keys(key_hex)
        iv = bytes(range(16))
        plain = b'{"e":"and_net","u":10142,"ip":"1.2.3.4","port":443}'
        proc = subprocess.run(
            ["openssl", "enc", "-aes-128-cbc", "-e", "-K", enc_key.hex(), "-iv", iv.hex()],
            input=plain,
            capture_output=True,
            check=True,
        )
        counter_bytes = struct.pack(">Q", 1)
        signed = counter_bytes + iv + proc.stdout
        tag = hmac.new(mac_key, signed, hashlib.sha256).digest()[:16]
        body = signed + tag

        decoder = AuthenticatedFrameDecoder(key_hex)
        decoded, err = decoder.open_frame_body(body)
        self.assertIsNone(err)
        self.assertEqual(decoded, plain.decode("utf-8"))

        _, replay_err = decoder.open_frame_body(body)
        self.assertEqual(replay_err, "replay")

        tampered = body[:-1] + bytes([body[-1] ^ 0xFF])
        _, mac_err = decoder.open_frame_body(tampered)
        self.assertEqual(mac_err, "bad_mac")

        registry = UidPackageRegistry()
        registry.update({10209: "com.maltrace.reproducer"})
        correlator = CorrelateAndroidTelemetryUseCase(registry)
        feed_kernel_network_correlation(decoded, correlator)
        feed_kernel_network_correlation('{"e":"and_net","u":10209,"p":2818,"ip":"::ffff:198.51.100.47","port":4444}', correlator)
        enriched = enrich_kernel_event_package('{"e":"and_exec","u":10209,"pkg":"u0_a209","path":"/system/bin/id"}', registry)
        self.assertEqual(json.loads(enriched)["pkg"], "com.maltrace.reproducer")

    def test_emulator_command_and_adb_parsers(self):
        cfg = AndroidVmConfig(avd_name="maltrace_api35", detonation=True, network_policy=NETWORK_POLICY_ISOLATED, restore_snapshot="clean-v1")
        cmd = build_emulator_command("/sdk/emulator", cfg, "/tmp/cap.pcap", 5554)
        self.assertIn("-read-only", cmd)
        self.assertIn("-no-snapshot-save", cmd)
        self.assertIn("-tcpdump", cmd)
        self.assertIn("-wifi-user-mode-options", cmd)
        self.assertIn("-network-user-mode-options", cmd)
        self.assertIn("restrict=on", " ".join(cmd))

        ldd_sample = "\tlibbpf.so.1 => /usr/lib/x86_64-linux-gnu/libbpf.so.1 (0x00007f)\n\t/lib64/ld-linux-x86-64.so.2 (0x00007f)\n"
        self.assertEqual(
            parse_ldd_library_paths(ldd_sample),
            ["/usr/lib/x86_64-linux-gnu/libbpf.so.1", "/lib64/ld-linux-x86-64.so.2"],
        )
        remote_cmd = build_remote_agent_command(
            "/sdk/adb",
            "emulator-5554",
            "/data/local/tmp/maltrace_android_agent",
            "/data/local/tmp/maltrace_bpf",
            remote_libs_dir="/data/local/tmp/maltrace_libs",
            loader_basename="ld-linux-x86-64.so.2",
        )
        self.assertIn("--library-path", remote_cmd)
        self.assertIn("/data/local/tmp/maltrace_libs/ld-linux-x86-64.so.2", remote_cmd)

        pkgs = parse_packages_list_text("com.evil.banker 10142 0 /data/user/0/com.evil.banker default\n")
        self.assertEqual(pkgs[10142], "com.evil.banker")
        flags = parse_kernel_config_flags("CONFIG_BPF_SYSCALL=y\nCONFIG_KPROBES=y\nCONFIG_DEBUG_INFO_BTF=y\n")
        self.assertTrue(flags["CONFIG_BPF_SYSCALL"])
        self.assertTrue(flags["CONFIG_KPROBES"])
        self.assertFalse(flags["CONFIG_ANDROID_BINDER_IPC"])

    def test_frida_hook_line_parsing_and_sanitization(self):
        raw = 'MALTRACE_HOOK:{"e":"and_hook","ts":"14:00:01Z","k":"dex_class_loader","f":"DYNAMIC_DEX_API","t":"/data/user/0/com.evil.banker/files/payload.dex\\nINJECT","d":"DexClassLoader"}'
        out = parse_frida_hook_line(raw, "com.evil.banker")
        self.assertIsNotNone(out)
        parsed = json.loads(out)
        self.assertEqual(parsed["prov"], "frida_hook")
        self.assertEqual(parsed["pkg"], "com.evil.banker")
        self.assertEqual(parsed["f"], "DYNAMIC_DEX_API")
        self.assertNotIn("\n", parsed["t"])
        self.assertIsNone(parse_frida_hook_line("random console noise", "com.evil.banker"))


if __name__ == "__main__":
    unittest.main()
