import io
import json
import os
import shutil
import sys
import tempfile
import threading
import types
import unittest
import urllib.error
import urllib.request
import zipfile
from unittest import mock

REPOSITORY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VIRTUAL_MACHINE_DIR = os.path.join(REPOSITORY_ROOT, "virtual_machine")
if REPOSITORY_ROOT not in sys.path:
    sys.path.insert(0, REPOSITORY_ROOT)

import report_pdf
from report_pdf import (
    ReportBuildError,
    build_analysis_report,
    compile_latex_to_pdf,
    escape_latex,
    extract_verdict_and_severity,
    prepare_batch_report_data,
    render_analysis_latex,
)

PDFLATEX_AVAILABLE = shutil.which("pdflatex") is not None


def _load_pipeline_web():
    if VIRTUAL_MACHINE_DIR not in sys.path:
        sys.path.insert(0, VIRTUAL_MACHINE_DIR)
    try:
        import pipeline_web as loaded_module
        return loaded_module
    except ModuleNotFoundError:
        pass

    sentinel = object()
    previous_log_watcher = sys.modules.get("log_watcher", sentinel)
    stub = types.ModuleType("log_watcher")
    stub.RagRetriever = object
    stub.build_prompt_template = lambda attack_enabled=False, platform="linux": ""
    stub.FINAL_REPORT_PROMPT_TEMPLATE = ""
    stub.format_rag_block = lambda retrieval: ""
    stub.format_apk_context_block = lambda apk_profile: ""
    stub.build_process_tree_block = lambda events: ""
    stub.format_incident_block = lambda records: ""
    sys.modules["log_watcher"] = stub
    try:
        sys.modules.pop("pipeline_web", None)
        import pipeline_web as loaded_module
        return loaded_module
    except Exception:
        return None
    finally:
        if previous_log_watcher is sentinel:
            sys.modules.pop("log_watcher", None)
        else:
            sys.modules["log_watcher"] = previous_log_watcher


PIPELINE_WEB = _load_pipeline_web()


def _make_full_threat_batch(marker_path=None):
    write18_payload = f"\\write18{{touch {marker_path}}}" if marker_path else r"\write18{echo pwned}"
    return {
        "id": 42,
        "label": "Batch #42 — Análise Crítica",
        "status": "complete",
        "timestamp": 1760000000.0,
        "event_count": 5,
        "duration": 6.45,
        "tokens": 312,
        "llm_provider": "claude",
        "llm_model": "claude-haiku-4-5",
        "events": [
            r"[ebpf:ch1] 14:22:01  upd8r            4903     0        execve     /tmp/payload \input{/etc/passwd}",
            f"[ebpf:ch3] {write18_payload} " + r"\end{verbatim} [10cm]",
            "[ebpf:ch5] COMM: upd8r PID: 4903 UID: 0 FILE: /var/log/auth.log \x00\x07",
            "[ebpf:ch6] COMM: nc PID: 4903 UID: 0 IP: 185.220.101.47 :4444 FLAGS: SUSPICIOUS",
            "[ebpf:ch8] Atenção: detecção de ação maliciosa ⚠ — fluxo → C2 🔥",
        ],
        "response": (
            "VERDICT: THREAT\n"
            "SEVERITY: 5\n"
            "ATTACK: T1620, T1070.002\n"
            "ANALYSIS: Detecção de execução fileless com payload adversarial "
            r"\input{/etc/passwd} e \write18{echo pwned} e \end{verbatim} [10cm]. "
            "Cadeia de ação: escalação → execução → beacon — risco crítico ⚠ 🔥."
        ),
        "rag": {
            "category": "fileless_execution",
            "confidence": "HIGH",
            "score": 0.914,
            "dense_similarity": 0.876,
            "categories": ["fileless_execution", "log_tampering"],
            "hyde_degraded": True,
        },
        "attack": {
            "version": "18.1",
            "techniques": [
                {
                    "id": "T1620",
                    "name": "Reflective Code Loading",
                    "tactics": ["Defense Evasion"],
                    "url": "https://attack.mitre.org/techniques/T1620/",
                },
                {
                    "id": "T1070.002",
                    "name": "Clear Linux or Mac System Logs",
                    "tactics": ["Defense Evasion"],
                    "replaces": "T1070",
                },
            ],
            "dropped": [
                {"id": "T9999", "reason": "not in ATT&CK catalog"},
            ],
        },
        "search": {
            "performed": True,
            "terms": ["185.220.101.47"],
            "sources": [
                {
                    "term": "185.220.101.47",
                    "type": "ip",
                    "title": "AbuseIPDB — malicious (98%)",
                    "url": "https://www.abuseipdb.com/check/185.220.101.47",
                    "snippet": "Known C2 node → multiple reports ⚠",
                }
            ],
        },
        "factual_warnings": [
            "Claimed PID 9999 not found in raw telemetry",
        ],
        "digest_text": (
            "== BATCH SUMMARY ==\n"
            "Total events: 5\n"
            "Payload check: \\input{/etc/passwd} \\write18{echo pwned} [10cm]"
        ),
        "digest_stats": {
            "total": 5,
            "control_noise": 1,
            "parsed": 4,
            "unparsed": 1,
            "groups": 3,
            "in_baseline": 0,
            "lost_events": 4,
            "auth_failures": 2,
            "heartbeat_sensors": ["dangerous_syscalls", "network_suspicious"],
            "silent_sensors": ["persistence_activity"],
            "sensor_health": {
                "dangerous_syscalls": {"heartbeats": 4, "last_sequence": 120, "gaps": 0, "restarts": 0, "dead": False},
                "log_tampering": {"heartbeats": 1, "last_sequence": 88, "gaps": 2, "restarts": 1, "dead": True},
            },
        },
    }


def _make_external_safe_batch():
    return {
        "id": 7,
        "label": "External Backup Audit",
        "status": "complete",
        "timestamp": 1760000500.0,
        "events": [
            "2026-10-14T02:00:01 cron[612]: (backup) CMD (/usr/local/bin/nightly-backup.sh)",
            "2026-10-14T02:00:02 pid=2210 comm=nightly-backup.sh execve /usr/bin/rsync -a /srv/data /mnt/backup",
            "2026-10-14T02:09:12 pid=2210 comm=nightly-backup.sh exit status=0",
        ],
        "response": (
            "VERDICT: SAFE\n"
            "SEVERITY: 1\n"
            "ANALYSIS: Scheduled backup job completed normally with exit status 0."
        ),
        "rag": {
            "category": "UNKNOWN",
            "confidence": "LOW",
            "score": 0.08,
            "dense_similarity": 0.11,
            "categories": [],
            "hyde_degraded": False,
        },
        "search": {
            "performed": False,
            "terms": [],
            "results": [],
            "note": "No public indicators found in this batch.",
        },
        "tokens": 110,
        "duration": 2.3,
    }


class EscapeLatexTests(unittest.TestCase):
    def test_special_characters_escaped_without_double_escaping(self):
        expected_pairs = [
            ("\\", r"\textbackslash{}"),
            ("{", r"\{"),
            ("}", r"\}"),
            ("$", r"\$"),
            ("&", r"\&"),
            ("#", r"\#"),
            ("_", r"\_"),
            ("%", r"\%"),
            ("^", r"\textasciicircum{}"),
            ("~", r"\textasciitilde{}"),
            ("<", r"\textless{}"),
            (">", r"\textgreater{}"),
            ("|", r"\textbar{}"),
        ]
        for raw_char, expected in expected_pairs:
            with self.subTest(char=raw_char):
                self.assertEqual(escape_latex(raw_char), expected)

        combined_raw = "".join(char for char, _ in expected_pairs)
        combined_expected = "".join(expected for _, expected in expected_pairs)
        escaped = escape_latex(combined_raw)
        self.assertEqual(escaped, combined_expected)
        self.assertNotIn(r"\textbackslash\{\}", escaped)
        self.assertNotIn(r"\textasciicircum\{\}", escaped)
        self.assertNotIn(r"\textasciitilde\{\}", escaped)

    def test_none_empty_and_non_string_inputs(self):
        self.assertEqual(escape_latex(None), "")
        self.assertEqual(escape_latex(""), "")
        self.assertEqual(escape_latex(12345), "12345")

    def test_adversarial_telemetry_payloads(self):
        write18 = escape_latex(r"\write18{id}")
        self.assertEqual(write18, r"\textbackslash{}write18\{id\}")
        self.assertNotIn(r"\write18{", write18)

        input_payload = escape_latex(r"\input{/etc/passwd}")
        self.assertEqual(input_payload, r"\textbackslash{}input\{/etc/passwd\}")
        self.assertNotIn(r"\input{", input_payload)

        verbatim_break = escape_latex(r"\end{verbatim}")
        self.assertEqual(verbatim_break, r"\textbackslash{}end\{verbatim\}")
        self.assertNotIn(r"\end{verbatim}", verbatim_break)

        bracket_spacing = escape_latex("[10cm]")
        self.assertEqual(bracket_spacing, "[10cm]")

        control_payload = "a\x00b\x01c\x07d\x1be\x7ff\x80g\x9fh\xadi\r\nj\tk"
        cleaned = escape_latex(control_payload)
        self.assertEqual(cleaned, "abcdefghi\nj\tk")
        self.assertNotIn("\x00", cleaned)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\r", cleaned)

    def test_portuguese_unicode_and_symbols(self):
        pt_text = "Detecção de ação suspeita: execução é padrão, não há exceção"
        self.assertEqual(escape_latex(pt_text), pt_text)

        self.assertEqual(escape_latex("⚠ aviso"), "[!] aviso")
        self.assertEqual(escape_latex("⚠️ aviso"), "[!] aviso")
        self.assertEqual(escape_latex("a—b"), "a--b")
        self.assertEqual(escape_latex("a→b"), r"a-\textgreater{}b")
        self.assertEqual(escape_latex("alerta 🚨 fogo 🔥"), "alerta ? fogo ?")
        for ch in escape_latex("ação é ã ⚠ — → 🚨 🔥"):
            self.assertLessEqual(ord(ch), 0xFF)


class VerdictAndPreparationTests(unittest.TestCase):
    def test_extract_verdict_and_severity_variants(self):
        self.assertEqual(
            extract_verdict_and_severity("VERDICT: THREAT\nSEVERITY: 5\nANALYSIS: critical"),
            ("THREAT", 5),
        )
        self.assertEqual(
            extract_verdict_and_severity("VERDICT: SUSPICIOUS\nSEVERITY: 3\nANALYSIS: check"),
            ("SUSPICIOUS", 3),
        )
        self.assertEqual(
            extract_verdict_and_severity("VERDICT: SAFE\nSEVERITY: 1\nANALYSIS: benign"),
            ("SAFE", 1),
        )
        self.assertEqual(
            extract_verdict_and_severity("**VERDICT:** THREAT\n**SEVERITY:** 4/5\nANALYSIS: markdown"),
            ("THREAT", 4),
        )
        self.assertEqual(
            extract_verdict_and_severity("This response has no structured fields."),
            ("UNKNOWN", None),
        )
        self.assertEqual(extract_verdict_and_severity(""), ("UNKNOWN", None))

    def test_prepare_full_main_batch(self):
        batch = _make_full_threat_batch()
        data = prepare_batch_report_data(batch, external=False)

        self.assertEqual(data["id"], 42)
        self.assertFalse(data["external"])
        self.assertEqual(data["verdict"], "THREAT")
        self.assertEqual(data["severity"], 5)
        self.assertEqual(data["severity_label"], "Critical")
        self.assertEqual(data["confidence"], "MEDIUM")
        self.assertTrue(data["classification_adjustments"])
        self.assertEqual(data["llm_provider"], "claude")
        self.assertEqual(data["llm_model"], "claude-haiku-4-5")
        self.assertEqual(data["created_at"], "2025-10-09T08:53:20Z")

        self.assertEqual(data["rag"]["category"], "fileless_execution")
        self.assertEqual(data["rag"]["confidence"], "HIGH")
        self.assertTrue(data["rag"]["hyde_degraded"])
        self.assertEqual(data["rag"]["categories"], ["fileless_execution", "log_tampering"])

        self.assertEqual(data["attack"]["version"], "18.1")
        self.assertEqual(len(data["attack"]["techniques"]), 2)
        self.assertEqual(data["attack"]["techniques"][1]["replaces"], "T1070")
        self.assertEqual(data["attack"]["dropped"][0]["id"], "T9999")
        self.assertEqual(data["attack"]["replaced"], [{"from": "T1070", "to": "T1070.002"}])

        self.assertTrue(data["search"]["performed"])
        self.assertEqual(len(data["search"]["results"]), 1)
        self.assertEqual(data["search"]["results"][0]["term"], "185.220.101.47")
        self.assertEqual(data["factual_warnings"], ["Claimed PID 9999 not found in raw telemetry"])

        self.assertEqual(data["digest_stats"]["silent_sensors"], ["persistence_activity"])
        self.assertTrue(data["digest_stats"]["sensor_health"]["log_tampering"]["dead"])
        self.assertEqual(data["digest_stats"]["lost_events"], 4)
        self.assertEqual(data["digest_stats"]["auth_failures"], 2)

    def test_prepare_supports_search_results_key_and_llm_info_fallback(self):
        batch = {
            "id": 9,
            "status": "complete",
            "events": ["[ebpf:/dev/pts/9] COMM: python3          PID: 1015     UID: 0        FLAGS: 0x80000 FILE: /etc/passwd"],
            "response": "VERDICT: SUSPICIOUS\nSEVERITY: 3\nANALYSIS: read /etc/passwd",
            "search": {
                "performed": True,
                "terms": ["93.184.216.34"],
                "results": [
                    {
                        "indicator": "93.184.216.34",
                        "kind": "ip",
                        "title": "VirusTotal clean",
                        "url": "https://www.virustotal.com/gui/ip-address/93.184.216.34",
                        "summary": "0 detections",
                    }
                ],
            },
        }
        data = prepare_batch_report_data(
            batch,
            external=False,
            llm_info={"provider": "ollama", "model": "llama3.1:8b"},
        )
        self.assertEqual(data["llm_provider"], "ollama")
        self.assertEqual(data["llm_model"], "llama3.1:8b")
        self.assertEqual(data["label"], "Batch #9")
        self.assertEqual(len(data["search"]["results"]), 1)
        self.assertEqual(data["search"]["results"][0]["term"], "93.184.216.34")
        self.assertEqual(data["search"]["results"][0]["type"], "ip")
        self.assertEqual(data["search"]["results"][0]["snippet"], "0 detections")
        self.assertTrue(data["digest_text"].strip())
        self.assertEqual(data["digest_stats"]["total"], 1)
        self.assertEqual(data["digest_stats"]["parsed"], 1)

    def test_prepare_external_log_batch(self):
        batch = _make_external_safe_batch()
        data = prepare_batch_report_data(batch, external=True)
        self.assertTrue(data["external"])
        self.assertEqual(data["label"], "External Backup Audit")
        self.assertEqual(data["verdict"], "SAFE")
        self.assertEqual(data["severity"], 1)
        self.assertFalse(data["search"]["performed"])
        self.assertEqual(data["search"]["note"], "No public indicators found in this batch.")
        self.assertEqual(len(data["sample_events"]), 3)

        unlabeled = dict(batch)
        unlabeled.pop("label")
        unlabeled_data = prepare_batch_report_data(unlabeled, external=True)
        self.assertEqual(unlabeled_data["label"], "External #7")


class LatexRenderAndCompileTests(unittest.TestCase):
    def test_render_analysis_latex_contains_all_sections_alerts_and_no_verbatim(self):
        data = prepare_batch_report_data(_make_full_threat_batch(), external=False)
        tex = render_analysis_latex(data)

        self.assertIn(r"\documentclass", tex)
        self.assertIn(r"\begin{document}", tex)
        self.assertIn(r"\end{document}", tex)
        self.assertNotIn(r"\begin{verbatim}", tex)
        self.assertNotIn(r"\end{verbatim}", tex)

        expected_sections = [
            r"\reportsection{1. Executive Summary}",
            r"\reportsection{2. Telemetry Metrics \& Sensor Health}",
            r"\reportsection{3. RAG Context \& MITRE ATT\&CK Mapping}",
            r"\reportsection{4. External Search Enrichment}",
            r"\reportsection{5. LLM Analysis \& Factual Consistency}",
            r"\reportsection{6. Batch Digest \& Event Sample}",
        ]
        for section in expected_sections:
            with self.subTest(section=section):
                self.assertIn(section, tex)

        self.assertIn(r"Telemetry \& Sensor Health Alerts", tex)
        self.assertIn("Lost telemetry events reported: 4.", tex)
        self.assertIn("Telemetry authentication failures detected: 2 frame(s).", tex)
        self.assertIn("Silent sensors (missing heartbeat in batch):", tex)
        self.assertIn("Dead sensors (process exited):", tex)
        self.assertIn("HyDE Retrieval Degraded", tex)
        self.assertIn("Deterministic Classification Adjustments", tex)
        self.assertIn("5 / 5 (Critical)", tex)
        self.assertIn("Confidence:", tex)
        self.assertIn("Factual Consistency Warnings (Unverified Claims)", tex)
        self.assertIn(r"\textbackslash{}input\{/etc/passwd\}", tex)
        self.assertIn(r"\textbackslash{}write18\{echo pwned\}", tex)
        self.assertNotIn(r"\input{/etc/passwd}", tex)
        self.assertNotIn(r"\write18{", tex)

    def test_render_analysis_latex_includes_vector_maltrace_logo(self):
        data = prepare_batch_report_data(_make_full_threat_batch(), external=False)
        tex = render_analysis_latex(data)
        preamble, _, body = tex.partition(r"\begin{document}")

        self.assertIn(r"\usepackage{tikz}", preamble)
        self.assertIn("maltraceAccent", preamble)
        self.assertIn(r"\newcommand{\maltracelogo}", preamble)
        self.assertIn(r"\maltracelogo{", preamble)
        self.assertTrue(
            any(r"\fancyhead[L]" in line and r"\maltracelogo{" in line for line in preamble.splitlines())
        )
        main_header = body.split(r"\reportsection{1. Executive Summary}", 1)[0]
        self.assertIn(r"\maltracelogo{", main_header)
        self.assertGreaterEqual(tex.count(r"\maltracelogo{"), 2)

    @unittest.skipUnless(PDFLATEX_AVAILABLE, "pdflatex not installed")
    def test_compile_full_threat_batch_with_adversarial_payloads(self):
        with tempfile.TemporaryDirectory(prefix="maltrace_sec_test_") as sec_dir:
            marker_path = os.path.join(sec_dir, "pwned_marker")
            batch = _make_full_threat_batch(marker_path=marker_path)
            tex, pdf_bytes = build_analysis_report(batch, external=False)

            self.assertIn(r"\documentclass", tex)
            self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
            self.assertGreater(len(pdf_bytes), 1000)
            self.assertFalse(os.path.exists(marker_path))
            self.assertNotIn(b"root:x:0:0:", pdf_bytes)

            pdftotext_bin = shutil.which("pdftotext")
            if pdftotext_bin:
                import subprocess

                pdf_file = os.path.join(sec_dir, "out.pdf")
                with open(pdf_file, "wb") as handle:
                    handle.write(pdf_bytes)
                extracted = subprocess.run(
                    [pdftotext_bin, pdf_file, "-"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if extracted.returncode == 0:
                    self.assertNotIn("root:x:0:0:", extracted.stdout)
                    self.assertIn("THREAT", extracted.stdout)

    @unittest.skipUnless(PDFLATEX_AVAILABLE, "pdflatex not installed")
    def test_compile_external_safe_batch(self):
        tex, pdf_bytes = build_analysis_report(_make_external_safe_batch(), external=True)
        self.assertIn("External Log Upload", tex)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 1000)

    def test_compile_latex_to_pdf_raises_when_pdflatex_missing(self):
        with mock.patch.object(report_pdf.shutil, "which", return_value=None):
            with self.assertRaises(ReportBuildError) as ctx:
                compile_latex_to_pdf(r"\documentclass{article}\begin{document}ok\end{document}")
            self.assertIn("pdflatex", ctx.exception.message.lower())

    def test_compile_latex_to_pdf_raises_on_empty_source(self):
        with self.assertRaises(ReportBuildError):
            compile_latex_to_pdf("   ")


@unittest.skipUnless(PIPELINE_WEB is not None, "pipeline_web could not be imported")
class PipelineReportEndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._original_state = PIPELINE_WEB.state
        cls.server = PIPELINE_WEB.ThreadedHTTPServer(("127.0.0.1", 0), PIPELINE_WEB.DashboardHandler)
        cls.host, cls.port = cls.server.server_address
        cls.base_url = f"http://{cls.host}:{cls.port}"
        cls.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        cls.server_thread = threading.Thread(
            target=cls.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        cls.server_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join(timeout=5)
        PIPELINE_WEB.state = cls._original_state

    def setUp(self):
        PIPELINE_WEB.state = PIPELINE_WEB.PipelineState()
        rex_response = (
            "VERDICT: THREAT\n"
            "SEVERITY: 4\n"
            "CONFIDENCE: HIGH\n"
            "ANALYSIS: chmod (pid 2072) and nohup (pid 2074) executed /tmp/rex_box/WTEpZSFwgb, "
            "which queried ipinfo.io, ipv4.icanhazip.com and www.trackip.net."
        )
        rex_rag = {
            "category": "suspicious_exec",
            "confidence": "MEDIUM",
            "score": 0.99,
            "dense_similarity": 0.44,
            "categories": ["suspicious_exec", "network_suspicious"],
            "hyde_degraded": False,
        }
        with PIPELINE_WEB.state.lock:
            PIPELINE_WEB.state.batches = [
                {
                    "id": 1,
                    "timestamp": 1760000000.0,
                    "events": [
                        "[ebpf:ch1] 14:18:04  cron             612      0        execve     /usr/sbin/cron",
                    ],
                    "event_count": 1,
                    "response": "VERDICT: SAFE\nSEVERITY: 1\nCONFIDENCE: HIGH\nANALYSIS: Routine system cron activity.",
                    "attack": None,
                    "classification": PIPELINE_WEB.classify_batch_response(
                        "VERDICT: SAFE\nSEVERITY: 1\nCONFIDENCE: HIGH\nANALYSIS: Routine system cron activity.",
                        PIPELINE_WEB.ClassificationContext(external=False),
                    ).to_dict(),
                    "status": "complete",
                    "tokens": 110,
                    "duration": 2.0,
                    "rag": {"category": "UNKNOWN", "confidence": "LOW", "score": 0.1, "dense_similarity": 0.1, "categories": [], "hyde_degraded": False},
                    "llm_provider": "ollama",
                    "llm_model": "llama3.1",
                },
                {
                    "id": 10,
                    "timestamp": 1760000050.0,
                    "events": [
                        "[ebpf:ch9] TIME: 13:07:01  COMM: chmod            PID: 2072     PPID: 2071     UID: 1000   PATH: /tmp/rex_box/WTEpZSFwgb FLAGS: [CHMOD_CALLED]",
                        "[ebpf:ch9] TIME: 13:07:01  COMM: nohup            PID: 2074     PPID: 2071     UID: 1000   PATH: /tmp/rex_box/WTEpZSFwgb FLAGS: [SUSPICIOUS_PATH]",
                        '[ebpf:ch6] {"e":"dns_proc","c":"WTEpZSFwgb","p":2074,"u":1000,"sp":41070}',
                        '[ebpf:ch6] {"e":"dns_proc","c":"WTEpZSFwgb","p":2074,"u":1000,"sp":46499}',
                        '[ebpf:ch6] {"e":"dns_proc","c":"WTEpZSFwgb","p":2074,"u":1000,"sp":33233}',
                        '[network:ch10] {"packet_number": 2012, "timestamp": "2026-12-10T16:07:02.518816+00:00", "ethernet": {"src_mac": "00:00:00:00:00:00", "dst_mac": "00:00:00:00:00:00", "type": "0x800"}, "network": {"version": 4, "src_ip": "127.0.0.1", "dst_ip": "127.0.0.53", "protocol_number": 17, "protocol_name": "UDP", "ttl": 64, "tos": 0, "identification": 51479, "flags": "DF", "fragment_offset": 0, "total_length": 55, "header_length": 20}, "transport": {"protocol": "UDP", "src_port": 41070, "dst_port": 53, "length": 35, "checksum": 65130}, "dns": {"id": 51628, "is_response": false, "opcode": 0, "rcode": 0, "queries": [{"name": "ipinfo.io", "type": 28, "class": 1}]}, "payload": {"size_bytes": 0}, "services": {"src_service": null, "dst_service": "domain"}, "process": {"pid": 664, "name": "systemd-resolved", "exe": "/lib/systemd/systemd-resolved", "cmdline": ["/lib/systemd/systemd-resolved"], "username": "systemd-resolve", "status": "sleeping", "create_time": "2026-12-10T16:02:39.630000+00:00", "ppid": 1}, "direction": "outbound", "raw_packet_size": 69}',
                        '[network:ch10] {"packet_number": 2028, "timestamp": "2026-12-10T16:07:02.534085+00:00", "ethernet": {"src_mac": "00:00:00:00:00:00", "dst_mac": "00:00:00:00:00:00", "type": "0x800"}, "network": {"version": 4, "src_ip": "127.0.0.1", "dst_ip": "127.0.0.53", "protocol_number": 17, "protocol_name": "UDP", "ttl": 64, "tos": 0, "identification": 32974, "flags": "DF", "fragment_offset": 0, "total_length": 64, "header_length": 20}, "transport": {"protocol": "UDP", "src_port": 46499, "dst_port": 53, "length": 44, "checksum": 65139}, "dns": {"id": 1022, "is_response": false, "opcode": 0, "rcode": 0, "queries": [{"name": "ipv4.icanhazip.com", "type": 28, "class": 1}]}, "payload": {"size_bytes": 0}, "services": {"src_service": null, "dst_service": "domain"}, "process": {"pid": 664, "name": "systemd-resolved", "exe": "/lib/systemd/systemd-resolved", "cmdline": ["/lib/systemd/systemd-resolved"], "username": "systemd-resolve", "status": "sleeping", "create_time": "2026-12-10T16:02:39.630000+00:00", "ppid": 1}, "direction": "outbound", "raw_packet_size": 78}',
                        '[network:ch10] {"packet_number": 2044, "timestamp": "2026-12-10T16:07:02.541085+00:00", "ethernet": {"src_mac": "00:00:00:00:00:00", "dst_mac": "00:00:00:00:00:00", "type": "0x800"}, "network": {"version": 4, "src_ip": "127.0.0.1", "dst_ip": "127.0.0.53", "protocol_number": 17, "protocol_name": "UDP", "ttl": 64, "tos": 0, "identification": 34167, "flags": "DF", "fragment_offset": 0, "total_length": 61, "header_length": 20}, "transport": {"protocol": "UDP", "src_port": 33233, "dst_port": 53, "length": 41, "checksum": 65136}, "dns": {"id": 28463, "is_response": false, "opcode": 0, "rcode": 0, "queries": [{"name": "www.trackip.net", "type": 28, "class": 1}]}, "payload": {"size_bytes": 0}, "services": {"src_service": null, "dst_service": "domain"}, "process": {"pid": 664, "name": "systemd-resolved", "exe": "/lib/systemd/systemd-resolved", "cmdline": ["/lib/systemd/systemd-resolved"], "username": "systemd-resolve", "status": "sleeping", "create_time": "2026-12-10T16:02:39.630000+00:00", "ppid": 1}, "direction": "outbound", "raw_packet_size": 75}',
                    ],
                    "event_count": 8,
                    "response": rex_response,
                    "attack": None,
                    "classification": PIPELINE_WEB.classify_batch_response(
                        rex_response,
                        PIPELINE_WEB.ClassificationContext(rag=rex_rag, external=False),
                    ).to_dict(),
                    "status": "complete",
                    "tokens": 156,
                    "duration": 11.1,
                    "rag": rex_rag,
                    "llm_provider": "claude",
                    "llm_model": "claude-haiku-5-5",
                },
                {
                    "id": 901,
                    "timestamp": 1760000100.0,
                    "events": ["[ebpf:ch1] sample"],
                    "event_count": 1,
                    "response": "",
                    "status": "analyzing",
                    "tokens": 0,
                    "duration": 0,
                    "rag": None,
                },
                {
                    "id": 902,
                    "timestamp": 1760000105.0,
                    "events": ["[ebpf:ch1] sample"],
                    "event_count": 1,
                    "response": "",
                    "status": "queued",
                    "tokens": 0,
                    "duration": 0,
                    "rag": None,
                },
            ]
            PIPELINE_WEB.state.external_batches = [
                {
                    "id": 1,
                    "label": "External sample A",
                    "timestamp": 1760000010.0,
                    "events": ["08:02:05 pid=163 procname=uswW7SbL func=connect ip=203.0.113.58 port=12132"],
                    "event_count": 1,
                    "analyzed_events": 1,
                    "response": "VERDICT: THREAT\nSEVERITY: 5\nCONFIDENCE: HIGH\nANALYSIS: Outbound connect to 203.0.113.58.",
                    "attack": None,
                    "search": {"performed": False, "terms": [], "sources": [], "note": None},
                    "status": "complete",
                    "tokens": 150,
                    "duration": 3.0,
                    "rag": {"category": "ransomware", "confidence": "HIGH", "score": 3.1, "dense_similarity": 0.78, "categories": ["ransomware"], "hyde_degraded": False},
                    "llm_provider": "ollama",
                    "llm_model": "llama3.1",
                },
                {
                    "id": 903,
                    "label": "Pending external",
                    "timestamp": 1760000110.0,
                    "events": ["raw line"],
                    "event_count": 1,
                    "analyzed_events": 1,
                    "response": "",
                    "status": "analyzing",
                    "tokens": 0,
                    "duration": 0,
                    "rag": None,
                },
            ]

    def _http_get(self, path):
        req = urllib.request.Request(f"{self.base_url}{path}", method="GET")
        try:
            with self.opener.open(req, timeout=40) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as err:
            try:
                return err.code, dict(err.headers.items()), err.read()
            finally:
                err.close()

    def _header(self, headers, name):
        target = name.lower()
        for key, value in headers.items():
            if key.lower() == target:
                return value
        return ""

    def test_batch_report_tex_endpoint(self):
        status, headers, body = self._http_get("/api/batch/1/report.tex")
        self.assertEqual(status, 200)
        self.assertIn("application/x-tex", self._header(headers, "Content-Type"))
        disposition = self._header(headers, "Content-Disposition")
        self.assertIn("attachment", disposition)
        self.assertIn('filename="maltrace_batch_report_0001.tex"', disposition)
        text = body.decode("utf-8")
        self.assertIn(r"\documentclass", text)
        self.assertIn(r"\reportsection{1. Executive Summary}", text)

    @unittest.skipUnless(PDFLATEX_AVAILABLE, "pdflatex not installed")
    def test_batch_report_pdf_attachment_and_inline(self):
        status, headers, body = self._http_get("/api/batch/1/report.pdf")
        self.assertEqual(status, 200)
        self.assertEqual(self._header(headers, "Content-Type"), "application/pdf")
        disposition = self._header(headers, "Content-Disposition")
        self.assertTrue(disposition.startswith("attachment;"))
        self.assertIn('filename="maltrace_batch_report_0001.pdf"', disposition)
        self.assertTrue(body.startswith(b"%PDF-"))
        self.assertGreater(len(body), 1000)

        status_inline, headers_inline, body_inline = self._http_get("/api/batch/1/report.pdf?inline=1")
        self.assertEqual(status_inline, 200)
        self.assertEqual(self._header(headers_inline, "Content-Type"), "application/pdf")
        disposition_inline = self._header(headers_inline, "Content-Disposition")
        self.assertTrue(disposition_inline.startswith("inline;"))
        self.assertIn('filename="maltrace_batch_report_0001.pdf"', disposition_inline)
        self.assertTrue(body_inline.startswith(b"%PDF-"))
        self.assertEqual(body, body_inline)

    def test_external_report_tex_endpoint(self):
        status, headers, body = self._http_get("/api/external/1/report.tex")
        self.assertEqual(status, 200)
        self.assertIn("application/x-tex", self._header(headers, "Content-Type"))
        disposition = self._header(headers, "Content-Disposition")
        self.assertIn("attachment", disposition)
        self.assertIn('filename="maltrace_external_report_0001.tex"', disposition)
        text = body.decode("utf-8")
        self.assertIn("External Log Upload", text)

    @unittest.skipUnless(PDFLATEX_AVAILABLE, "pdflatex not installed")
    def test_external_report_pdf_endpoint(self):
        status, headers, body = self._http_get("/api/external/1/report.pdf")
        self.assertEqual(status, 200)
        self.assertEqual(self._header(headers, "Content-Type"), "application/pdf")
        disposition = self._header(headers, "Content-Disposition")
        self.assertIn('filename="maltrace_external_report_0001.pdf"', disposition)
        self.assertTrue(body.startswith(b"%PDF-"))
        self.assertGreater(len(body), 1000)

    def test_report_endpoint_error_statuses(self):
        status_404_main, _, body_404_main = self._http_get("/api/batch/99999/report.tex")
        self.assertEqual(status_404_main, 404)
        self.assertIn("error", json.loads(body_404_main.decode("utf-8")))

        status_404_ext, _, body_404_ext = self._http_get("/api/external/99999/report.pdf")
        self.assertEqual(status_404_ext, 404)
        self.assertIn("error", json.loads(body_404_ext.decode("utf-8")))

        status_409_analyzing, _, _ = self._http_get("/api/batch/901/report.pdf")
        self.assertEqual(status_409_analyzing, 409)

        status_409_queued, _, _ = self._http_get("/api/batch/902/report.tex")
        self.assertEqual(status_409_queued, 409)

        status_409_ext, _, _ = self._http_get("/api/external/903/report.pdf")
        self.assertEqual(status_409_ext, 409)

        status_400_main, _, _ = self._http_get("/api/batch/invalid/report.pdf")
        self.assertEqual(status_400_main, 400)

        status_400_ext, _, _ = self._http_get("/api/external/notanid/report.tex")
        self.assertEqual(status_400_ext, 400)

    def test_batch_10_ransomware_rex_report_correlates_dns_and_builds_pdf(self):
        status, headers, body = self._http_get("/api/batch/10/report.tex")
        self.assertEqual(status, 200)
        self.assertIn("application/x-tex", self._header(headers, "Content-Type"))
        tex = body.decode("utf-8")
        self.assertIn("WTEpZSFwgb", tex)
        self.assertIn("ipinfo.io", tex)
        self.assertIn("ipv4.icanhazip.com", tex)
        self.assertIn("www.trackip.net", tex)
        self.assertIn("pid=2074", tex)
        self.assertIn("4 / 5 (High)", tex)
        self.assertIn("HIGH", tex)

        _, _, batch_list_body = self._http_get("/api/batches")
        batch_list = json.loads(batch_list_body.decode("utf-8"))
        batch10 = next(item for item in batch_list if item["id"] == 10)
        self.assertEqual(batch10["classification"]["verdict"], "THREAT")
        self.assertEqual(batch10["classification"]["severity"], 4)
        self.assertEqual(batch10["classification"]["severity_label"], "High")
        self.assertEqual(batch10["classification"]["confidence"], "HIGH")

        if shutil.which("pdflatex"):
            pdf_status, pdf_headers, pdf_body = self._http_get("/api/batch/10/report.pdf")
            self.assertEqual(pdf_status, 200)
            self.assertEqual(self._header(pdf_headers, "Content-Type"), "application/pdf")
            self.assertTrue(pdf_body.startswith(b"%PDF-"))
            self.assertGreater(len(pdf_body), 1000)

    def test_report_cache_is_not_exposed_in_batch_json_or_export_zip(self):
        tex_status, _, _ = self._http_get("/api/batch/1/report.tex")
        self.assertEqual(tex_status, 200)
        ext_tex_status, _, _ = self._http_get("/api/external/1/report.tex")
        self.assertEqual(ext_tex_status, 200)
        if PDFLATEX_AVAILABLE:
            pdf_status, _, _ = self._http_get("/api/batch/1/report.pdf")
            self.assertEqual(pdf_status, 200)

        with PIPELINE_WEB.state.lock:
            main_batch_internal = next(b for b in PIPELINE_WEB.state.batches if b["id"] == 1)
            self.assertIn(PIPELINE_WEB.REPORT_CACHE_KEY, main_batch_internal)

        batch_status, _, batch_body = self._http_get("/api/batch/1")
        self.assertEqual(batch_status, 200)
        batch_payload = json.loads(batch_body.decode("utf-8"))
        self.assertNotIn("report_cache", batch_payload)

        ext_status, _, ext_body = self._http_get("/api/external/1")
        self.assertEqual(ext_status, 200)
        ext_payload = json.loads(ext_body.decode("utf-8"))
        self.assertNotIn("report_cache", ext_payload)

        zip_status, zip_headers, zip_body = self._http_get("/api/export/batches.zip")
        self.assertEqual(zip_status, 200)
        self.assertEqual(self._header(zip_headers, "Content-Type"), "application/zip")
        with zipfile.ZipFile(io.BytesIO(zip_body), "r") as archive:
            names = archive.namelist()
            self.assertIn("batch_0001.json", names)
            for name in names:
                if name.startswith("batch_") and name.endswith(".json"):
                    entry = json.loads(archive.read(name).decode("utf-8"))
                    self.assertNotIn("report_cache", entry)


if __name__ == "__main__":
    unittest.main()
