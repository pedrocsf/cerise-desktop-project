import json
import os
import shutil
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request

REPOSITORY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VIRTUAL_MACHINE_DIR = os.path.join(REPOSITORY_ROOT, "virtual_machine")
if REPOSITORY_ROOT not in sys.path:
    sys.path.insert(0, REPOSITORY_ROOT)

from final_report import (
    FinalReportError,
    FinalReportOptions,
    SYNTHESIS_MODE_DETERMINISTIC,
    SYNTHESIS_MODE_FALLBACK,
    SYNTHESIS_MODE_LLM,
    SYNTHESIS_MODE_NO_FINDINGS,
    build_final_report_data,
    compact_flagged_entries_for_prompt,
    compute_batches_fingerprint,
    parse_synthesis_response,
    select_complete_batches,
)
from report_pdf import build_final_report, render_final_report_latex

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
    stub.FINAL_REPORT_PROMPT_TEMPLATE = "OVERVIEW:\n{run_overview}\nIOCS:\n{consolidated_indicators}\nTIMELINE:\n{batch_timeline}"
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


def _make_sample_run_batches():
    return [
        {
            "id": 1,
            "status": "complete",
            "timestamp": 1760000000.0,
            "events": ["[ebpf:ch1] 14:18:02  cron 612 0 execve /usr/sbin/cron"],
            "event_count": 1,
            "response": "VERDICT: SAFE\nSEVERITY: 1\nCONFIDENCE: HIGH\nANALYSIS: Routine cron activity.",
            "rag": {"category": "UNKNOWN", "confidence": "LOW", "score": 0.1, "hyde_degraded": False},
            "llm_provider": "claude",
            "llm_model": "claude-haiku-5-5",
        },
        {
            "id": 2,
            "status": "complete",
            "timestamp": 1760000030.0,
            "events": [
                "[ebpf:ch8] COMM: vim PID: 3312 UID: 1000 FLAGS: 0x0 FILE: /etc/shadow",
            ],
            "event_count": 1,
            "response": "VERDICT: SUSPICIOUS\nSEVERITY: 2\nCONFIDENCE: MEDIUM\nANALYSIS: vim PID 3312 opened /etc/shadow.",
            "rag": {"category": "sensitive_file_access", "confidence": "MEDIUM", "score": 0.58, "hyde_degraded": False},
            "attack": {
                "version": "19.2",
                "techniques": [
                    {"id": "T1003.008", "name": "/etc/passwd and /etc/shadow", "tactics": ["Credential Access"], "url": "https://attack.mitre.org/techniques/T1003/008/"}
                ],
            },
            "llm_provider": "claude",
            "llm_model": "claude-haiku-5-5",
        },
        {
            "id": 3,
            "status": "complete",
            "timestamp": 1760000060.0,
            "events": [
                "[ebpf:ch9] COMM: upd8r PID: 4903 PPID: 4821 UID: 0 PATH: /tmp/.cache/upd8r FLAGS: [SUSPICIOUS_PATH]",
                "[ebpf:ch6] COMM: upd8r PID: 4903 UID: 0 IP: 185.220.101.47 :4444 FLAGS: SUSPICIOUS",
            ],
            "event_count": 2,
            "response": "VERDICT: THREAT\nSEVERITY: 5\nCONFIDENCE: HIGH\nANALYSIS: upd8r PID 4903 executed from /tmp/.cache/upd8r and beaconed to 185.220.101.47:4444.",
            "rag": {"category": "network_suspicious", "confidence": "HIGH", "score": 0.89, "hyde_degraded": False},
            "attack": {
                "version": "19.2",
                "techniques": [
                    {"id": "T1071", "name": "Application Layer Protocol", "tactics": ["Command and Control"]},
                    {"id": "T1059", "name": "Command and Scripting Interpreter", "tactics": ["Execution"]},
                ],
            },
            "search": {
                "performed": True,
                "terms": ["185.220.101.47"],
                "sources": [
                    {
                        "term": "185.220.101.47",
                        "type": "ip",
                        "title": "AbuseIPDB assessment: malicious — 98% confidence",
                        "snippet": "Known C2",
                    }
                ],
            },
            "llm_provider": "claude",
            "llm_model": "claude-haiku-5-5",
        },
        {
            "id": 4,
            "status": "complete",
            "timestamp": 1760000090.0,
            "events": [
                "[ebpf:ch1] 14:22:01  cron 612 0 execve /usr/sbin/cron",
            ],
            "event_count": 1,
            "response": "VERDICT: SAFE\nSEVERITY: 1\nCONFIDENCE: HIGH\nANALYSIS: Quiet window.",
            "digest_stats": {
                "total": 1,
                "parsed": 1,
                "unparsed": 0,
                "lost_events": 0,
                "auth_failures": 0,
                "heartbeat_sensors": ["dangerous_syscalls"],
                "silent_sensors": ["log_tampering"],
                "sensor_health": {
                    "log_tampering": {"heartbeats": 0, "last_sequence": None, "gaps": 0, "restarts": 0, "dead": True}
                },
            },
            "rag": {"category": "UNKNOWN", "confidence": "LOW", "score": 0.1, "hyde_degraded": False},
            "llm_provider": "claude",
            "llm_model": "claude-haiku-5-5",
        },
        {
            "id": 5,
            "status": "analyzing",
            "timestamp": 1760000120.0,
            "events": [],
            "event_count": 0,
            "response": "",
        },
    ]


class FinalReportDomainTests(unittest.TestCase):
    def test_selection_classification_and_cross_batch_rollup(self):
        batches = _make_sample_run_batches()
        data = build_final_report_data(batches, FinalReportOptions(include_llm=False))

        self.assertEqual(data["synthesis_mode"], SYNTHESIS_MODE_DETERMINISTIC)
        self.assertEqual(data["included_batch_ids"], [1, 2, 3, 4])
        self.assertEqual(data["flagged_batch_ids"], [2, 3])

        cls = data["run_classification"]
        self.assertEqual(cls["verdict"], "THREAT")
        self.assertEqual(cls["severity"], 5)
        self.assertEqual(cls["severity_label"], "Critical")
        self.assertEqual(cls["confidence"], "HIGH")
        self.assertEqual(cls["counts"], {"THREAT": 1, "SUSPICIOUS": 1, "SAFE": 1, "UNKNOWN": 1})

        timeline_ids = [item["id"] for item in data["timeline"]]
        self.assertEqual(timeline_ids, [2, 3, 4])
        self.assertEqual(data["timeline"][-1]["verdict"], "UNKNOWN")

        tech_ids = [t["id"] for t in data["attack"]["techniques"]]
        self.assertEqual(tech_ids, ["T1059", "T1003.008", "T1071"])

        net_iocs = {item["indicator"]: item for item in data["iocs"]["network"]}
        self.assertIn("185.220.101.47", net_iocs)
        self.assertIn("AbuseIPDB", net_iocs["185.220.101.47"]["reputation"])
        self.assertEqual(net_iocs["185.220.101.47"]["batch_ids"], [3])

        paths = {item["path"]: item for item in data["iocs"]["paths"]}
        self.assertIn("/etc/shadow", paths)
        self.assertIn("/tmp/.cache/upd8r", paths)

        integrity = data["telemetry_integrity"]
        self.assertEqual(integrity["unknown_batches"], [4])
        self.assertEqual(len(integrity["degraded_sensors"]), 1)
        self.assertEqual(integrity["degraded_sensors"][0]["sensor"], "log_tampering")
        self.assertEqual(integrity["degraded_sensors"][0]["first_dead_batch"], 4)

    def test_clean_run_skips_llm_synthesis(self):
        batches = [_make_sample_run_batches()[0]]
        called = []

        def fake_llm(prompt):
            called.append(prompt)
            return "EXECUTIVE_SUMMARY: should not run", None

        data = build_final_report_data(
            batches,
            FinalReportOptions(include_llm=True, llm_caller=fake_llm, prompt_template="{run_overview}"),
        )
        self.assertEqual(called, [])
        self.assertEqual(data["synthesis_mode"], SYNTHESIS_MODE_NO_FINDINGS)
        self.assertEqual(data["run_classification"]["verdict"], "SAFE")
        self.assertEqual(data["flagged_batch_ids"], [])
        self.assertEqual(data["appendix"], [])

    def test_llm_synthesis_parsing_and_factual_checking(self):
        batches = _make_sample_run_batches()
        llm_output = (
            "EXECUTIVE_SUMMARY: Confirmed threat from upd8r PID 4903.\n"
            "ATTACK_CHAIN: 1. [Batch #2] vim opened /etc/shadow.\n"
            "2. [Batch #3] upd8r connected to 185.220.101.47:4444.\n"
            "BEHAVIORAL_PROFILE: Post-exploitation implant.\n"
            "RECOMMENDATIONS: Block 185.220.101.47 and inspect PID 99999."
        )

        def fake_checker(corpus, text):
            return ["PID 99999"] if "99999" in text and "99999" not in corpus else []

        data = build_final_report_data(
            batches,
            FinalReportOptions(
                include_llm=True,
                llm_caller=lambda _prompt: (llm_output, None),
                prompt_template="{run_overview}\n{consolidated_indicators}\n{batch_timeline}",
                factual_checker=fake_checker,
            ),
        )
        self.assertEqual(data["synthesis_mode"], SYNTHESIS_MODE_LLM)
        self.assertIn("upd8r PID 4903", data["synthesis"]["executive_summary"])
        self.assertIn("[Batch #3]", data["synthesis"]["attack_chain"])
        self.assertEqual(data["synthesis"]["behavioral_profile"], "Post-exploitation implant.")
        self.assertEqual(data["synthesis_factual_warnings"], ["PID 99999"])

    def test_llm_failure_falls_back_to_deterministic(self):
        batches = _make_sample_run_batches()
        data = build_final_report_data(
            batches,
            FinalReportOptions(
                include_llm=True,
                llm_caller=lambda _prompt: (None, "HTTP 503 timeout"),
                prompt_template="{run_overview}\n{consolidated_indicators}\n{batch_timeline}",
            ),
        )
        self.assertEqual(data["synthesis_mode"], SYNTHESIS_MODE_FALLBACK)
        self.assertIn("HTTP 503 timeout", data["synthesis"]["note"])
        self.assertTrue(data["synthesis"]["attack_chain"])

    def test_compacts_repeated_batches(self):
        repeated = []
        for idx in range(1, 6):
            repeated.append({
                "id": idx,
                "timestamp": f"2026-12-11T10:00:0{idx}Z",
                "classification": {"verdict": "THREAT", "severity": 4, "severity_label": "High", "confidence": "HIGH"},
                "rag": {"category": "network_suspicious"},
                "digest_text": "== SUMMARY ==\ndns_query update.microsoft-setting.com count=8",
                "analysis": "Periodic DNS beacon.",
            })
        compacted, collapsed = compact_flagged_entries_for_prompt(repeated)
        self.assertEqual(len(compacted), 1)
        self.assertEqual(collapsed, 4)
        self.assertEqual(compacted[0]["repeat_count"], 5)
        self.assertEqual(compacted[0]["batch_ids"], [1, 2, 3, 4, 5])

    def test_fingerprint_and_validation_errors(self):
        batches = _make_sample_run_batches()
        fp1 = compute_batches_fingerprint(batches, include_llm=True)
        fp2 = compute_batches_fingerprint(batches, include_llm=False)
        self.assertNotEqual(fp1, fp2)

        with self.assertRaises(FinalReportError):
            select_complete_batches(batches, batch_ids=[999])
        with self.assertRaises(FinalReportError):
            select_complete_batches(batches, batch_ids=["bad"])
        with self.assertRaises(FinalReportError):
            build_final_report_data([])

    def test_parse_synthesis_fallback_for_unstructured_text(self):
        parsed = parse_synthesis_response("Plain single paragraph summary.")
        self.assertEqual(parsed["executive_summary"], "Plain single paragraph summary.")
        self.assertEqual(parsed["attack_chain"], "")

    def test_filters_control_noise_and_reverse_dns_from_iocs_and_processes(self):
        batches = _make_sample_run_batches()
        batches[2]["events"].extend([
            "[ebpf:ch1] 14:20:01 bpftrace 918 0 execve /usr/bin/bpftrace",
            "[ebpf:ch8] COMM: python3 PID: 999 UID: 0 FLAGS: 0x0 FILE: /etc/passwd",
            '[network:ch10] {"packet_number": 90, "timestamp": "2026-12-10T16:00:00+00:00", "ethernet": {"type": "0x800"}, "network": {"src_ip": "127.0.0.1", "dst_ip": "127.0.0.53", "protocol_name": "UDP"}, "transport": {"protocol": "UDP", "src_port": 51000, "dst_port": 53}, "dns": {"is_response": false, "queries": [{"name": "15.2.0.10.in-addr.arpa"}]}, "process": {"pid": 999, "name": "python3", "cmdline": ["python3", "/opt/cerise/supervisor/supervisor.py"]}}',
            '[network:ch10] {"packet_number": 91, "timestamp": "2026-12-10T16:00:01+00:00", "ethernet": {"type": "0x800"}, "network": {"src_ip": "127.0.0.1", "dst_ip": "127.0.0.53", "protocol_name": "UDP"}, "transport": {"protocol": "UDP", "src_port": 51001, "dst_port": 53}, "dns": {"is_response": false, "queries": [{"name": "1.0.0.127.in-addr.arpa"}]}, "process": {"pid": 664, "name": "systemd-resolved"}}',
        ])
        batches[2]["digest_stats"] = {
            "total": 6,
            "parsed": 6,
            "unparsed": 0,
            "lost_events": 0,
            "auth_failures": 0,
            "monitor_pids": [999],
            "heartbeat_sensors": [],
            "silent_sensors": [],
            "sensor_health": {},
        }
        data = build_final_report_data(batches, FinalReportOptions(include_llm=False))
        proc_comms = [p["comm"] for p in data["processes"]]
        self.assertNotIn("bpftrace", proc_comms)
        self.assertNotIn("python3", proc_comms)
        self.assertEqual(proc_comms[0], "upd8r")
        net_indicators = [i["indicator"] for i in data["iocs"]["network"]]
        self.assertNotIn("15.2.0.10", net_indicators)
        self.assertNotIn("1.0.0.127", net_indicators)
        self.assertNotIn("15.2.0.10.in-addr.arpa", net_indicators)


class FinalReportLatexAndPdfTests(unittest.TestCase):
    def test_render_final_report_escapes_adversarial_payloads_and_uses_logo(self):
        batches = _make_sample_run_batches()
        batches[2]["events"].append(r"[ebpf:ch9] COMM: evil PID: 5000 PPID: 1 UID: 0 PATH: /tmp/\input{/etc/passwd} [10cm] *evil")
        batches[2]["response"] += r" \write18{id} \end{verbatim} [10cm]"

        data = build_final_report_data(batches, FinalReportOptions(include_llm=False))
        tex = render_final_report_latex(data)

        self.assertIn(r"\documentclass", tex)
        self.assertIn(r"\maltracelogo{", tex)
        self.assertNotIn(r"\begin{verbatim}", tex)
        self.assertNotIn(r"\input{/etc/passwd}", tex)
        self.assertNotIn(r"\write18{", tex)

        for section in (
            r"\reportsection{1. Run Executive Summary}",
            r"\reportsection{2. Consolidated Attack Chain \& Behavioral Timeline}",
            r"\reportsection{3. Consolidated MITRE ATT\&CK Coverage",
            r"\reportsection{4. Consolidated Indicators \& External Reputation (IOCs)}",
            r"\reportsection{5. Telemetry Integrity, Blind Spots \& Factual Consistency}",
            r"\reportsection{6. Per-Batch Evidence Appendix (Suspicious \& Threat)}",
        ):
            self.assertIn(section, tex)

        if PDFLATEX_AVAILABLE:
            with tempfile.TemporaryDirectory(prefix="maltrace_final_sec_") as tmpdir:
                marker = os.path.join(tmpdir, "marker")
                batches[2]["response"] = batches[2]["response"].replace(
                    r"\write18{id}", f"\\write18{{touch {marker}}}"
                )
                hardened_data = build_final_report_data(batches, FinalReportOptions(include_llm=False))
                _, pdf_bytes = build_final_report(hardened_data)
                self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
                self.assertGreater(len(pdf_bytes), 1000)
                self.assertFalse(os.path.exists(marker))


@unittest.skipUnless(PIPELINE_WEB is not None, "pipeline_web could not be imported")
class PipelineFinalReportEndpointTests(unittest.TestCase):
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
        now = time.time()
        with PIPELINE_WEB.state.lock:
            PIPELINE_WEB.state.batches = [
                {
                    "id": 1,
                    "timestamp": now - 120,
                    "events": [
                        "[ebpf:ch1] 14:18:04  cron             612      0        execve     /usr/sbin/cron",
                    ],
                    "event_count": 1,
                    "response": "VERDICT: SAFE\nSEVERITY: 1\nCONFIDENCE: HIGH\nANALYSIS: Routine cron activity.",
                    "attack": None,
                    "status": "complete",
                    "tokens": 120,
                    "duration": 2.1,
                    "rag": {"category": "UNKNOWN", "confidence": "LOW", "score": 0.1, "dense_similarity": 0.1, "categories": [], "hyde_degraded": False},
                    "llm_provider": "ollama",
                    "llm_model": "llama3.1",
                },
                {
                    "id": 2,
                    "timestamp": now - 80,
                    "events": [
                        "[ebpf:ch8] COMM: vim              PID: 3312     UID: 1000    FLAGS: 0x0    FILE: /etc/shadow",
                    ],
                    "event_count": 1,
                    "response": "VERDICT: SUSPICIOUS\nSEVERITY: 2\nCONFIDENCE: MEDIUM\nANALYSIS: vim opened /etc/shadow.",
                    "attack": None,
                    "status": "complete",
                    "tokens": 140,
                    "duration": 2.4,
                    "rag": {"category": "sensitive_file_access", "confidence": "MEDIUM", "score": 0.58, "dense_similarity": 0.61, "categories": ["sensitive_file_access"], "hyde_degraded": False},
                    "llm_provider": "ollama",
                    "llm_model": "llama3.1",
                },
                {
                    "id": 3,
                    "timestamp": now - 40,
                    "events": [
                        "[ebpf:ch6] COMM: upd8r      PID: 4903   UID: 0      IP: 3118853167     :4444 FLAGS: SUSPICIOUS",
                        '[network:ch10] {"packet_number": 812, "timestamp": "2026-09-17T14:22:41.203981+00:00", "ethernet": {"src_mac": "52:54:00:12:34:56", "dst_mac": "52:55:0a:00:02:02", "type": "0x800"}, "network": {"version": 4, "src_ip": "10.0.2.15", "dst_ip": "185.220.101.47", "protocol_number": 6, "protocol_name": "TCP", "ttl": 64, "tos": 0, "identification": 44821, "flags": "DF", "fragment_offset": 0, "total_length": 68, "header_length": 20}, "transport": {"protocol": "TCP", "src_port": 51422, "dst_port": 4444, "flags": "PSH,ACK", "seq": 1, "ack": 1}, "payload": {"size_bytes": 16, "hex_preview": "4245414e0001000000000000000000"}, "process": {"pid": 4903, "name": "upd8r", "user": "root"}, "direction": "outbound", "raw_packet_size": 82}',
                    ],
                    "event_count": 2,
                    "response": "VERDICT: THREAT\nSEVERITY: 5\nCONFIDENCE: HIGH\nANALYSIS: upd8r (PID 4903) connected to 185.220.101.47:4444.",
                    "attack": None,
                    "status": "complete",
                    "tokens": 210,
                    "duration": 3.5,
                    "rag": {"category": "network_suspicious", "confidence": "HIGH", "score": 0.87, "dense_similarity": 0.82, "categories": ["network_suspicious"], "hyde_degraded": False},
                    "llm_provider": "ollama",
                    "llm_model": "llama3.1",
                },
                {
                    "id": 4,
                    "timestamp": now - 10,
                    "events": [
                        "[ebpf:ch9] TIME: 13:07:01  COMM: nohup            PID: 2074     PPID: 2071     UID: 1000   PATH: /tmp/rex_box/WTEpZSFwgb FLAGS: [SUSPICIOUS_PATH]",
                    ],
                    "event_count": 1,
                    "response": "VERDICT: THREAT\nSEVERITY: 4\nCONFIDENCE: HIGH\nANALYSIS: nohup (PID 2074) launched /tmp/rex_box/WTEpZSFwgb.",
                    "attack": None,
                    "status": "complete",
                    "tokens": 180,
                    "duration": 3.0,
                    "rag": {"category": "suspicious_exec", "confidence": "HIGH", "score": 0.91, "dense_similarity": 0.72, "categories": ["suspicious_exec"], "hyde_degraded": False},
                    "llm_provider": "ollama",
                    "llm_model": "llama3.1",
                },
            ]
            PIPELINE_WEB.state.batch_counter = len(PIPELINE_WEB.state.batches)
            PIPELINE_WEB.state.final_report = PIPELINE_WEB._empty_final_report_state()

    def _request(self, method, path, payload=None):
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(f"{self.base_url}{path}", data=body, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=40) as resp:
                return resp.status, dict(resp.headers.items()), resp.read()
        except urllib.error.HTTPError as err:
            try:
                return err.code, dict(err.headers.items()), err.read()
            finally:
                err.close()

    def _wait_ready(self, timeout=10.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            status, _, body = self._request("GET", "/api/report/final/status")
            self.assertEqual(status, 200)
            data = json.loads(body.decode("utf-8"))
            if data["status"] in ("ready", "error"):
                return data
            time.sleep(0.05)
        self.fail("Timed out waiting for final report generation")

    def test_final_report_lifecycle_downloads_cache_and_stale_detection(self):
        st_status, _, st_body = self._request("GET", "/api/report/final/status")
        self.assertEqual(st_status, 200)
        initial = json.loads(st_body.decode("utf-8"))
        self.assertEqual(initial["status"], "idle")
        self.assertEqual(initial["eligible_counts"]["total_complete"], 4)
        self.assertEqual(initial["eligible_counts"]["threat"], 2)
        self.assertEqual(initial["eligible_counts"]["suspicious"], 1)
        self.assertNotIn("tex", initial)
        self.assertNotIn("pdf", initial)

        before_status, _, _ = self._request("GET", "/api/report/final.tex")
        self.assertEqual(before_status, 409)

        gen_status, _, _ = self._request("POST", "/api/report/final/generate", {"include_llm": False})
        self.assertIn(gen_status, (200, 202))
        ready = self._wait_ready()
        self.assertEqual(ready["status"], "ready")
        self.assertFalse(ready["stale"])
        self.assertEqual(ready["synthesis_mode"], SYNTHESIS_MODE_DETERMINISTIC)
        self.assertEqual(ready["run_classification"]["verdict"], "THREAT")
        self.assertEqual(ready["run_classification"]["severity"], 5)
        self.assertEqual(ready["synthesis_factual_warnings"], [])
        self.assertNotIn("tex", ready)
        self.assertNotIn("pdf", ready)

        cached_status, _, _ = self._request("POST", "/api/report/final/generate", {"include_llm": False})
        self.assertEqual(cached_status, 200)

        tex_status, tex_headers, tex_body = self._request("GET", "/api/report/final.tex")
        self.assertEqual(tex_status, 200)
        tex_text = tex_body.decode("utf-8")
        self.assertIn("Session Report", tex_text)
        self.assertIn("185.220.101.47", tex_text)
        self.assertIn("WTEpZSFwgb", tex_text)
        self.assertIn("maltrace_session_report.tex", tex_headers.get("Content-Disposition", ""))

        if PDFLATEX_AVAILABLE:
            pdf_status, pdf_headers, pdf_body = self._request("GET", "/api/report/final.pdf")
            self.assertEqual(pdf_status, 200)
            self.assertTrue(pdf_body.startswith(b"%PDF-"))
            self.assertIn("attachment", pdf_headers.get("Content-Disposition", ""))

            inline_status, inline_headers, inline_body = self._request("GET", "/api/report/final.pdf?inline=1")
            self.assertEqual(inline_status, 200)
            self.assertTrue(inline_headers.get("Content-Disposition", "").startswith("inline;"))
            self.assertEqual(pdf_body, inline_body)

        with PIPELINE_WEB.state.lock:
            PIPELINE_WEB.state.batches.append({
                "id": 11,
                "status": "complete",
                "timestamp": time.time(),
                "events": ["[ebpf:ch1] 14:30:00 cron 999 0 execve /usr/sbin/cron"],
                "event_count": 1,
                "response": "VERDICT: SAFE\nSEVERITY: 1\nCONFIDENCE: HIGH\nANALYSIS: New batch.",
            })

        stale_status, _, stale_body = self._request("GET", "/api/report/final/status")
        self.assertEqual(stale_status, 200)
        self.assertTrue(json.loads(stale_body.decode("utf-8"))["stale"])

    def test_final_report_error_responses(self):
        bad_status, _, _ = self._request("POST", "/api/report/final/generate", {"include_llm": "yes"})
        self.assertEqual(bad_status, 400)

        missing_status, _, _ = self._request("POST", "/api/report/final/generate", {"batch_ids": [999]})
        self.assertEqual(missing_status, 400)

        with PIPELINE_WEB.state.lock:
            PIPELINE_WEB.state.batches = []
        empty_status, _, _ = self._request("POST", "/api/report/final/generate", {})
        self.assertEqual(empty_status, 409)


if __name__ == "__main__":
    unittest.main()
