import json
import os
import shutil
import subprocess
import threading
import time
from typing import Optional

from android_sandbox.domain.entities import ATTR_API_HOOK, PROVENANCE_FRIDA_HOOK
from android_sandbox.domain.errors import EmulatorControlError
from android_sandbox.domain.repositories import EventCallback

HOOK_LINE_PREFIX = "MALTRACE_HOOK:"
HEARTBEAT_INTERVAL_SECONDS = 5.0
MAX_HOOK_FIELD_CHARS = 160
HOOK_SCRIPT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hooks", "android_api_hooks.js")


def _clean_field(value: object) -> str:
    text = str(value or "")
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text)
    return " ".join(cleaned.split())[:MAX_HOOK_FIELD_CHARS]


def parse_frida_hook_line(raw_line: str, package_name: str) -> Optional[str]:
    idx = (raw_line or "").find(HOOK_LINE_PREFIX)
    if idx < 0:
        return None
    body = raw_line[idx + len(HOOK_LINE_PREFIX):].strip()
    try:
        payload = json.loads(body)
    except ValueError:
        return None
    if not isinstance(payload, dict) or payload.get("e") != "and_hook":
        return None
    normalized = {
        "e": "and_hook",
        "ts": _clean_field(payload.get("ts"))[:16],
        "prov": PROVENANCE_FRIDA_HOOK,
        "attr": ATTR_API_HOOK,
        "pkg": _clean_field(package_name),
        "k": _clean_field(payload.get("k")),
        "f": _clean_field(payload.get("f")),
        "t": _clean_field(payload.get("t")),
        "d": _clean_field(payload.get("d")),
    }
    return json.dumps(normalized, separators=(",", ":"))


class FridaHookCollector:
    def __init__(self, script_path: str = HOOK_SCRIPT_PATH):
        self._script_path = script_path
        self._stop_event = threading.Event()
        self._proc: Optional[subprocess.Popen] = None
        self._read_thread: Optional[threading.Thread] = None
        self._hb_thread: Optional[threading.Thread] = None
        self._hb_seq = 0
        self._package_name = ""

    def attach(self, serial: str, package_name: str, on_event: EventCallback) -> None:
        frida_bin = shutil.which("frida")
        if not frida_bin:
            raise EmulatorControlError("frida CLI is not installed on the host; disable Deep API Hooks or install frida-tools")
        if not os.path.isfile(self._script_path):
            raise EmulatorControlError(f"Frida hook script not found: {self._script_path}")
        self.detach()
        self._package_name = package_name
        self._stop_event.clear()
        cmd = [frida_bin, "-D", serial, "-f", package_name, "-l", self._script_path]
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="replace",
            )
        except OSError as exc:
            raise EmulatorControlError(f"Failed to launch frida: {exc}") from exc
        self._read_thread = threading.Thread(target=self._read_loop, args=(on_event,), daemon=True)
        self._hb_thread = threading.Thread(target=self._hb_loop, args=(on_event,), daemon=True)
        self._read_thread.start()
        self._hb_thread.start()

    def detach(self) -> None:
        self._stop_event.set()
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except (OSError, subprocess.SubprocessError):
                pass
            self._proc = None
        for th in (self._read_thread, self._hb_thread):
            if th is not None:
                th.join(timeout=2.0)
        self._read_thread = None
        self._hb_thread = None

    def is_attached(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def _emit_heartbeat(self, on_event: EventCallback, alive: int) -> None:
        self._hb_seq += 1
        hb = json.dumps({"e": "hb", "s": "android_frida_hook", "q": self._hb_seq, "a": alive}, separators=(",", ":"))
        on_event("ebpf:android_frida_hook", hb)

    def _read_loop(self, on_event: EventCallback) -> None:
        if self._proc is None or self._proc.stdout is None:
            return
        for raw in self._proc.stdout:
            if self._stop_event.is_set():
                break
            normalized = parse_frida_hook_line(raw, self._package_name)
            if normalized:
                on_event("android_hook:android_frida_hook", normalized)

    def _hb_loop(self, on_event: EventCallback) -> None:
        self._emit_heartbeat(on_event, 1)
        last = time.monotonic()
        while not self._stop_event.is_set() and self.is_attached():
            now = time.monotonic()
            if now - last >= HEARTBEAT_INTERVAL_SECONDS:
                self._emit_heartbeat(on_event, 1)
                last = now
            time.sleep(0.5)
        self._emit_heartbeat(on_event, 0)
