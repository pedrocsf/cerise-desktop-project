import json
import shutil
import unittest

import attack_mapping
import batch_digest
import report_pdf
import search_enrichment


SAMPLE_ANDROID_LINES = [
    '[ebpf:android_ebpf] {"e":"hb","s":"android_ebpf","q":1,"a":1}',
    '[ebpf:android_host_net] {"e":"hb","s":"android_host_net","q":1,"a":1}',
    '[ebpf:android_sys_audit] {"e":"hb","s":"android_sys_audit","q":1,"a":1}',
    '[ebpf:android_ebpf] {"e":"and_net","ts":"14:10:01Z","prov":"kernel_ebpf","attr":"direct_uid","u":10142,"pkg":"com.evil.banker","p":4100,"pp":900,"c":"AsyncTask #1","ip":"185.220.101.47","port":443,"proto":6,"f":1,"n":0,"tp":0,"bc":0,"path":"","d":""}',
    '[ebpf:android_ebpf] {"e":"and_file","ts":"14:10:02Z","prov":"kernel_ebpf","attr":"direct_uid","u":10142,"pkg":"com.evil.banker","p":4100,"pp":900,"c":"AsyncTask #1","ip":"","port":0,"proto":0,"f":10,"n":0,"tp":0,"bc":0,"path":"stage2.dex","d":"files"}',
    '[ebpf:android_ebpf] {"e":"and_mass","ts":"14:10:03Z","prov":"kernel_ebpf","attr":"direct_uid","u":10142,"pkg":"com.evil.banker","p":4100,"pp":900,"c":"AsyncTask #1","ip":"","port":0,"proto":0,"f":8,"n":64,"tp":0,"bc":0,"path":"","d":"open_wr"}',
    '[ebpf:android_ebpf] {"e":"and_exec","ts":"14:10:04Z","prov":"kernel_ebpf","attr":"direct_uid","u":10142,"pkg":"com.evil.banker","p":4105,"pp":4100,"c":"sh","ip":"","port":0,"proto":0,"f":0,"n":0,"tp":0,"bc":0,"path":"/system/bin/sh","d":""}',
    '[ebpf:android_ebpf] {"e":"and_priv","ts":"14:10:05Z","prov":"kernel_ebpf","attr":"direct_uid","u":10142,"pkg":"com.evil.banker","p":4105,"pp":4100,"c":"exploit","ip":"","port":0,"proto":0,"f":16,"n":0,"tp":0,"bc":0,"path":"","d":"commit_creds_root"}',
    '[ebpf:android_ebpf] {"e":"and_binder","ts":"14:10:06Z","prov":"kernel_ebpf","attr":"direct_uid","u":10142,"pkg":"com.evil.banker","p":4100,"pp":900,"c":"Binder:4100","ip":"","port":0,"proto":0,"f":0,"n":0,"tp":1200,"bc":42,"path":"","d":""}',
    '[android_sys:android_sys_audit] {"e":"and_sys","ts":"14:10:07Z","prov":"android_sys","attr":"system_audit","k":"appop_used","pkg":"com.evil.banker","t":"READ_SMS","f":"SMS_EXFIL_OR_SEND","d":"allow:+1s"}',
    '[android_sys:android_sys_audit] {"e":"and_sys","ts":"14:10:08Z","prov":"android_sys","attr":"system_audit","k":"accessibility_enabled","pkg":"com.evil.banker","t":"com.evil.banker/.AccSvc","f":"ACCESSIBILITY_ABUSE","d":"enabled_accessibility_service"}',
    '[android_hook:android_frida_hook] {"e":"and_hook","ts":"14:10:09Z","prov":"frida_hook","attr":"api_hook","pkg":"com.evil.banker","k":"dex_class_loader","f":"DYNAMIC_DEX_API","t":"/data/user/0/com.evil.banker/files/stage2.dex","d":"DexClassLoader"}',
    '[network:android_host_net] ' + json.dumps({
        "packet_number": 1,
        "timestamp": "2026-12-11T14:10:01Z",
        "direction": "outbound",
        "provenance": "host_net",
        "attribution": "sni_ip_match",
        "network": {"protocol_name": "TCP", "src_ip": "10.0.2.15", "dst_ip": "185.220.101.47"},
        "transport": {"src_port": 49152, "dst_port": 443, "flags": ["PSH", "ACK"]},
        "tls": {"sni": "c2.banker.test", "version": "3.3"},
        "process": {"name": "com.evil.banker", "pid": 4100, "username": 10142},
    }, separators=(",", ":")),
]


class AndroidDigestAndCoreTests(unittest.TestCase):
    def test_android_digest_parses_all_channels_with_provenance_and_zero_unparsed(self):
        digest = batch_digest.build_digest(
            SAMPLE_ANDROID_LINES,
            expected_sensors={"android_ebpf", "android_host_net", "android_sys_audit"},
            platform="android",
        )
        self.assertEqual(digest.stats["unparsed"], 0)
        self.assertEqual(digest.stats["silent_sensors"], [])
        self.assertEqual(digest.stats["heartbeat_sensors"], ["android_ebpf", "android_host_net", "android_sys_audit"])
        self.assertIn("BATCH DIGEST (ANDROID)", digest.text)
        self.assertIn("com.evil.banker", digest.text)
        self.assertIn("prov=kernel_ebpf", digest.text)
        self.assertIn("prov=host_net", digest.text)
        self.assertIn("prov=android_sys", digest.text)
        self.assertIn("prov=frida_hook", digest.text)
        self.assertIn("sni=c2.banker.test", digest.text)
        self.assertIn("SMS_EXFIL_OR_SEND", digest.text)
        self.assertIn("ACCESSIBILITY_ABUSE", digest.text)
        self.assertIn("ROOT_TRANSITION", digest.text)

    def test_android_silent_sensor_warning(self):
        digest = batch_digest.build_digest(
            SAMPLE_ANDROID_LINES[1:],
            expected_sensors={"android_ebpf", "android_host_net"},
            platform="android",
        )
        self.assertEqual(digest.stats["silent_sensors"], ["android_ebpf"])
        self.assertIn("SENSOR SILENT", digest.text)

    def test_mobile_attack_mapping_accepts_android_and_rejects_unknown(self):
        text = "VERDICT: THREAT\nSEVERITY: 5\nCONFIDENCE: HIGH\nATTACK: T1417.001, T1636.004, T1626.001, T9999\nANALYSIS: Banker.\n"
        mapped = attack_mapping.map_attack(text, platform="android")
        self.assertIsNotNone(mapped)
        self.assertEqual(mapped["domain"], "Mobile (Android)")
        accepted_ids = [item["id"] for item in mapped["techniques"]]
        self.assertEqual(accepted_ids, ["T1417.001", "T1636.004", "T1626.001"])
        rejected_ids = [item["id"] for item in mapped["rejected"]]
        self.assertIn("T9999", rejected_ids)

    def test_android_search_enrichment_filters_android_benign_domains(self):
        candidates = search_enrichment.extract_search_candidates("time.android.com c2.banker.test connectivitycheck.gstatic.com")
        selected = search_enrichment.select_automatic_terms(candidates, platform="android")
        self.assertIn("c2.banker.test", selected)
        self.assertNotIn("time.android.com", selected)
        self.assertNotIn("connectivitycheck.gstatic.com", selected)

    def test_android_pdf_report_renders_and_compiles_with_adversarial_apk_metadata(self):
        batch = {
            "id": 7,
            "platform": "android",
            "status": "complete",
            "created_at": 1700000100,
            "duration": 9.4,
            "tokens": 210,
            "llm_provider": "claude",
            "llm_model": "claude-haiku-5-5",
            "events": SAMPLE_ANDROID_LINES,
            "rag": {"category": "android_accessibility_abuse", "confidence": "HIGH", "score": 6.4, "dense_similarity": 0.84, "categories": ["android_accessibility_abuse"]},
            "attack": attack_mapping.map_attack("ATTACK: T1417.001, T1636.004", platform="android"),
            "response": "VERDICT: THREAT\nSEVERITY: 5\nCONFIDENCE: HIGH\nANALYSIS: Target com.evil.banker abused Accessibility and READ_SMS then contacted c2.banker.test.",
            "android_context": {
                "avd_name": "maltrace_api35",
                "network_policy": "isolated",
                "frida_hooks_enabled": False,
                "gates": {"isolation_passed": True},
                "apk_profile": {
                    "package_name": r"com.evil.\input{/etc/passwd}.banker",
                    "sha256": "a" * 64,
                    "dangerous_permissions": [r"android.permission.READ_SMS", r"\write18{id}[bad]"],
                },
            },
        }
        tex = report_pdf.build_analysis_tex(batch)
        self.assertIn("Android Security Analysis Report", tex)
        self.assertIn("Android Target APK", tex)
        self.assertIn("Mobile (Android)", tex)
        self.assertNotIn(r"\input{/etc/passwd}", tex)
        self.assertNotIn(r"\write18{id}", tex)
        if shutil.which("pdflatex"):
            _, pdf_bytes = report_pdf.build_analysis_report(batch)
            self.assertTrue(pdf_bytes.startswith(b"%PDF-"))


if __name__ == "__main__":
    unittest.main()
