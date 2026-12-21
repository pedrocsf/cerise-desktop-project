import io
import json
import os
import sys
import threading
import types
import unittest
import urllib.error
import urllib.request
import zipfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VM_DIR = os.path.join(REPO_ROOT, "virtual_machine")
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if VM_DIR not in sys.path:
    sys.path.insert(0, VM_DIR)


def _load_pipeline_web():
    try:
        import pipeline_web as loaded
        return loaded
    except ModuleNotFoundError:
        pass
    sentinel = object()
    prev = sys.modules.get("log_watcher", sentinel)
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
        import pipeline_web as loaded
        return loaded
    finally:
        if prev is sentinel:
            sys.modules.pop("log_watcher", None)
        else:
            sys.modules["log_watcher"] = prev


pipeline_web = _load_pipeline_web()
from android_sandbox.domain.entities import (
    AndroidKernelCapabilities,
    AndroidSnapshot,
    AvdInfo,
)
from android_sandbox.presentation.controllers.android_api_controller import AndroidApiController


class _FakeRuntime:
    def __init__(self):
        self.running = False
        self.pid = None
        self.serial = None
        self.snaps = [AndroidSnapshot(tag="clean-android-v1", created_at="2026-12-11 17:00:00")]

    def list_avds(self):
        return [AvdInfo(name="maltrace_api35", api_level=35, abi="x86_64", is_userdebug=True)]

    def start(self, config):
        self.running = True
        self.pid = 7777
        self.serial = "emulator-5554"
        return self.pid, self.serial, "/tmp/nonexistent.pcap"

    def stop(self):
        self.running = False
        self.pid = None
        self.serial = None

    def pause(self):
        return None

    def resume(self):
        return None

    def is_running(self):
        return self.running

    def get_pid(self):
        return self.pid

    def get_serial(self):
        return self.serial

    def list_snapshots(self, avd_name):
        return list(self.snaps)

    def create_snapshot(self, tag):
        self.snaps.append(AndroidSnapshot(tag=tag))

    def restore_snapshot(self, tag):
        return None

    def delete_snapshot(self, avd_name, tag):
        self.snaps = [s for s in self.snaps if s.tag != tag]


class _FakeAdb:
    def __init__(self):
        self.taps = []
        self.keys = []

    def wait_for_boot(self, serial, timeout_seconds):
        return None

    def inspect_kernel_capabilities(self, serial):
        return AndroidKernelCapabilities(
            kernel_release="6.12.69-android16",
            has_bpf_syscall=True,
            has_kprobes=True,
            has_tracepoints=True,
            has_btf=True,
            has_binder_ipc=True,
            has_bpf_lsm=True,
            is_rootable=True,
            abi="x86_64",
        )

    def verify_isolation(self, serial):
        return True

    def read_packages_list(self, serial):
        return {10150: "com.test.sample"}

    def install_apk(self, serial, apk_path, auto_grant):
        return None

    def launch_component(self, serial, package_name, component):
        return f"{package_name}/{component or '.MainActivity'}"

    def send_keyevent(self, serial, keycode):
        self.keys.append(keycode)

    def send_tap(self, serial, x, y):
        self.taps.append((x, y))

    def send_swipe(self, serial, coords, duration_ms=220):
        return None

    def send_text(self, serial, text):
        return None

    def capture_screenshot(self, serial):
        return b"\x89PNG\r\n\x1a\nfakepng"


def _make_fake_apk_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", "com.test.sample android.permission.READ_SMS android.permission.CAMERA")
        zf.writestr("lib/arm64-v8a/libprobe.so", b"\x7fELF0000")
        zf.writestr("META-INF/CERT.RSA", b"dummycert")
    return buf.getvalue()


class AndroidApiIntegrationTests(unittest.TestCase):
    def setUp(self):
        self._orig_controller = pipeline_web.android_controller
        self._orig_platform = pipeline_web.state.target_platform
        self._orig_running = pipeline_web.state.vm_running
        self._orig_busy = pipeline_web.state.vm_busy
        self._orig_t0 = pipeline_web.state.detonation_t0
        self._orig_batches = list(pipeline_web.state.batches)

        self.runtime = _FakeRuntime()
        self.adb = _FakeAdb()
        pipeline_web.android_controller = AndroidApiController(
            state_dir=VM_DIR,
            on_telemetry_event=pipeline_web.ingest_android_telemetry_event,
            runtime=self.runtime,
            adb=self.adb,
        )
        pipeline_web.state.target_platform = "linux"
        pipeline_web.state.vm_running = False
        pipeline_web.state.vm_busy = False
        pipeline_web.state.detonation_t0 = None

        self.server = pipeline_web.ThreadedHTTPServer(("127.0.0.1", 0), pipeline_web.DashboardHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        pipeline_web.android_controller.cleanup()
        pipeline_web.android_controller = self._orig_controller
        pipeline_web.state.target_platform = self._orig_platform
        pipeline_web.state.vm_running = self._orig_running
        pipeline_web.state.vm_busy = self._orig_busy
        pipeline_web.state.detonation_t0 = self._orig_t0
        pipeline_web.state.batches = self._orig_batches

    def _req(self, method, path, body=None, headers=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        req_headers = dict(headers or {})
        data = None
        if isinstance(body, dict):
            data = json.dumps(body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif isinstance(body, bytes):
            data = body
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as err:
            try:
                return err.code, err.headers, err.read()
            finally:
                err.close()

    def test_platform_switch_and_guard_when_running(self):
        code, _, raw = self._req("GET", "/api/platform")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["platform"], "linux")

        code, _, raw = self._req("POST", "/api/platform", {"platform": "android"})
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["platform"], "android")

        pipeline_web.state.vm_running = True
        code, _, _ = self._req("POST", "/api/platform", {"platform": "linux"})
        self.assertEqual(code, 409)

        pipeline_web.state.vm_running = False
        code, _, _ = self._req("POST", "/api/platform", {"platform": "windows"})
        self.assertEqual(code, 400)

    def test_android_avds_config_apk_inspect_detonate_input_and_screen(self):
        self._req("POST", "/api/platform", {"platform": "android"})
        code, _, raw = self._req("GET", "/api/android/avds")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["avds"][0]["name"], "maltrace_api35")

        code, _, _ = self._req("POST", "/api/android/config", {"detonation": True, "network_policy": "setup_internet"})
        self.assertEqual(code, 400)

        code, _, raw = self._req(
            "POST",
            "/api/android/config",
            {"avd_name": "maltrace_api35", "ram_mb": 4096, "cpus": 4, "detonation": True, "network_policy": "isolated"},
        )
        self.assertEqual(code, 200)

        code, _, _ = self._req("POST", "/api/android/apk/inspect", b"NOTAZIP", {"X-Filename": "bad.apk"})
        self.assertEqual(code, 400)

        apk_bytes = _make_fake_apk_bytes()
        code, _, raw = self._req(
            "POST",
            "/api/android/apk/inspect",
            apk_bytes,
            {"X-Filename": "sample.apk", "Content-Type": "application/octet-stream"},
        )
        self.assertEqual(code, 200)
        apk = json.loads(raw)["apk"]
        self.assertEqual(apk["package_name"], "com.test.sample")
        self.assertIn("android.permission.READ_SMS", apk["dangerous_permissions"])

        self.runtime.start(pipeline_web.android_controller._config)
        code, _, raw = self._req("POST", "/api/android/apk/detonate", {"auto_grant_permissions": True, "launch_main_activity": True})
        self.assertEqual(code, 200)
        det = json.loads(raw)["detonation"]
        self.assertEqual(det["package_name"], "com.test.sample")
        self.assertEqual(det["uid"], 10150)
        self.assertIsNotNone(pipeline_web.state.detonation_t0)

        code, _, _ = self._req("POST", "/api/android/input", {"action": "tap", "x": 120, "y": 340})
        self.assertEqual(code, 200)
        self.assertEqual(self.adb.taps, [(120, 340)])

        code, headers, raw = self._req("GET", "/api/android/screen.png")
        self.assertEqual(code, 200)
        self.assertEqual(headers.get("Content-Type"), "image/png")
        self.assertTrue(raw.startswith(b"\x89PNG"))

        code, _, raw = self._req("GET", "/api/status")
        self.assertEqual(code, 200)
        st = json.loads(raw)
        self.assertEqual(st["platform"], "android")
        self.assertEqual(st["android"]["active_apk"]["package_name"], "com.test.sample")


if __name__ == "__main__":
    unittest.main()
