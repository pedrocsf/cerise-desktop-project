from datetime import datetime, timezone
import json
import re
import subprocess
import threading
import time
from typing import Dict, List, Optional, Set, Tuple

from android_sandbox.domain.entities import ATTR_SYSTEM_AUDIT, PROVENANCE_ANDROID_SYS
from android_sandbox.domain.repositories import EventCallback
from android_sandbox.domain.use_cases.collect_telemetry import UidPackageRegistry

HEARTBEAT_INTERVAL_SECONDS = 5.0
DUMPSYS_POLL_SECONDS = 15.0
DUMPSYS_CMD_TIMEOUT = 15
DETAIL_MAX_CHARS = 180

WATCHED_APPOPS = frozenset({
    "READ_SMS",
    "SEND_SMS",
    "RECEIVE_SMS",
    "READ_CONTACTS",
    "WRITE_CONTACTS",
    "READ_CALL_LOG",
    "RECORD_AUDIO",
    "CAMERA",
    "FINE_LOCATION",
    "COARSE_LOCATION",
    "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES",
    "BIND_ACCESSIBILITY_SERVICE",
    "GET_USAGE_STATS",
    "PROJECT_MEDIA",
    "MANAGE_EXTERNAL_STORAGE",
})

APPOP_FLAGS_MAP = {
    "READ_SMS": "SMS_EXFIL_OR_SEND",
    "SEND_SMS": "SMS_EXFIL_OR_SEND",
    "RECEIVE_SMS": "SMS_EXFIL_OR_SEND",
    "SYSTEM_ALERT_WINDOW": "OVERLAY_ABUSE",
    "BIND_ACCESSIBILITY_SERVICE": "ACCESSIBILITY_ABUSE",
    "REQUEST_INSTALL_PACKAGES": "SILENT_APK_INSTALL",
    "PROJECT_MEDIA": "SCREEN_CAPTURE_ABUSE",
}

LOGCAT_TAGS = (
    "ActivityManager:I",
    "PackageManager:I",
    "AccessibilityManagerService:I",
    "DevicePolicyManager:I",
    "AppOps:I",
    "DexLoadReporter:I",
    "MediaProjectionManagerService:I",
    "auditd:I",
    "SELinux:I",
    "*:S",
)

_LOGCAT_EPOCH_RE = re.compile(r"^\s*(\d+\.\d+)\s+(\d+)\s+(\d+)\s+([VDIWEFA])\s+([^:\s]+)\s*:\s*(.*)$")
_UID_BLOCK_RE = re.compile(r"^\s*Uid\s+(u\d+_a\d+|\d+):")
_PKG_BLOCK_RE = re.compile(r"^\s*Package\s+([A-Za-z0-9_.-]+):")
_OP_LINE_RE = re.compile(r"^\s*([A-Z0-9_]+):\s*(allow|ignore|deny|default|foreground)(.*)$")
_ACCESS_TIME_RE = re.compile(r"Access:\s*\[([^\]]+)\]|time=\+([^\s,]+)")
_ACCESSIBILITY_SVC_RE = re.compile(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.$]+)")
_DEVICE_ADMIN_RE = re.compile(r"ComponentInfo\{([^}]+)\}")
_AVC_DENIED_RE = re.compile(r"avc:\s+denied\s+\{([^}]+)\}.*scontext=(\S+).*tcontext=(\S+)")
_INSTALL_PKG_RE = re.compile(r"(?:Installing|Adding|Package)\s+([A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+)")
_DEX_LOAD_RE = re.compile(r"([A-Za-z0-9_./-]+\.(?:dex|jar|apk|oat))")


def _utc_now_clock() -> str:
    return datetime.now(tz=timezone.utc).strftime("%H:%M:%SZ")


def _epoch_to_utc_clock(epoch_str: str) -> str:
    try:
        return datetime.fromtimestamp(float(epoch_str), tz=timezone.utc).strftime("%H:%M:%SZ")
    except (ValueError, OSError):
        return _utc_now_clock()


def _sanitize_text(text: str, limit: int = DETAIL_MAX_CHARS) -> str:
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in (text or ""))
    cleaned = " ".join(cleaned.split())
    return cleaned[:limit]


def parse_appops_snapshot(output: str) -> Dict[Tuple[str, str], str]:
    snapshot: Dict[Tuple[str, str], str] = {}
    current_pkg = ""
    current_op = ""
    for line in (output or "").splitlines():
        pkg_match = _PKG_BLOCK_RE.match(line)
        if pkg_match:
            current_pkg = pkg_match.group(1)
            current_op = ""
            continue
        op_match = _OP_LINE_RE.match(line)
        if op_match and current_pkg:
            op_name, mode, rest = op_match.groups()
            current_op = op_name
            if op_name in WATCHED_APPOPS:
                time_match = _ACCESS_TIME_RE.search(rest)
                marker = f"{mode}:{time_match.group(1) or time_match.group(2)}" if time_match else mode
                snapshot[(current_pkg, op_name)] = marker
            continue
        if current_pkg and current_op in WATCHED_APPOPS:
            time_match = _ACCESS_TIME_RE.search(line)
            if time_match:
                prev = snapshot.get((current_pkg, current_op), "allow")
                token = time_match.group(1) or time_match.group(2)
                snapshot[(current_pkg, current_op)] = f"{prev.split(':', 1)[0]}:{token}"
    return snapshot


def diff_appops_snapshots(
    previous: Dict[Tuple[str, str], str],
    current: Dict[Tuple[str, str], str],
) -> List[Tuple[str, str, str]]:
    changes: List[Tuple[str, str, str]] = []
    for key, marker in sorted(current.items()):
        if previous.get(key) != marker and ":" in marker:
            changes.append((key[0], key[1], marker))
    return changes


def parse_enabled_accessibility(output: str) -> Set[str]:
    enabled: Set[str] = set()
    for line in (output or "").splitlines():
        if "Enabled services" in line or "Bound services" in line:
            for match in _ACCESSIBILITY_SVC_RE.findall(line):
                enabled.add(match)
    return enabled


def parse_device_admins(output: str) -> Set[str]:
    return set(_DEVICE_ADMIN_RE.findall(output or ""))


def parse_logcat_line(line: str, target_package: str = "") -> Optional[Dict[str, object]]:
    match = _LOGCAT_EPOCH_RE.match(line or "")
    if not match:
        return None
    epoch_str, pid_str, _, _, tag, message = match.groups()
    msg_clean = _sanitize_text(message)
    ts = _epoch_to_utc_clock(epoch_str)
    pid = int(pid_str)

    avc_match = _AVC_DENIED_RE.search(msg_clean)
    if avc_match:
        return {
            "e": "and_sys",
            "ts": ts,
            "prov": PROVENANCE_ANDROID_SYS,
            "attr": ATTR_SYSTEM_AUDIT,
            "k": "selinux_denial",
            "p": pid,
            "pkg": target_package if target_package and target_package in msg_clean else "",
            "t": _sanitize_text(f"{avc_match.group(1)} {avc_match.group(2)} -> {avc_match.group(3)}", 120),
            "f": "SELINUX_DENIAL",
            "d": msg_clean,
        }

    if tag == "AccessibilityManagerService" and ("enable" in msg_clean.lower() or "bind" in msg_clean.lower()):
        return {
            "e": "and_sys",
            "ts": ts,
            "prov": PROVENANCE_ANDROID_SYS,
            "attr": ATTR_SYSTEM_AUDIT,
            "k": "accessibility_change",
            "p": pid,
            "pkg": target_package if target_package and target_package in msg_clean else "",
            "t": msg_clean[:100],
            "f": "ACCESSIBILITY_ABUSE",
            "d": tag,
        }

    if tag == "DevicePolicyManager" and ("admin" in msg_clean.lower() or "lock" in msg_clean.lower()):
        return {
            "e": "and_sys",
            "ts": ts,
            "prov": PROVENANCE_ANDROID_SYS,
            "attr": ATTR_SYSTEM_AUDIT,
            "k": "device_admin_event",
            "p": pid,
            "pkg": target_package if target_package and target_package in msg_clean else "",
            "t": msg_clean[:100],
            "f": "DEVICE_ADMIN_ENABLED",
            "d": tag,
        }

    if tag == "DexLoadReporter":
        dex_match = _DEX_LOAD_RE.search(msg_clean)
        if dex_match:
            return {
                "e": "and_sys",
                "ts": ts,
                "prov": PROVENANCE_ANDROID_SYS,
                "attr": ATTR_SYSTEM_AUDIT,
                "k": "dex_load_report",
                "p": pid,
                "pkg": target_package if target_package and target_package in msg_clean else "",
                "t": dex_match.group(1),
                "f": "DYNAMIC_CODE_LOAD",
                "d": msg_clean,
            }

    if tag == "PackageManager" and ("Installing" in msg_clean or "Adding" in msg_clean):
        pkg_match = _INSTALL_PKG_RE.search(msg_clean)
        if pkg_match:
            return {
                "e": "and_sys",
                "ts": ts,
                "prov": PROVENANCE_ANDROID_SYS,
                "attr": ATTR_SYSTEM_AUDIT,
                "k": "package_install",
                "p": pid,
                "pkg": pkg_match.group(1),
                "t": pkg_match.group(1),
                "f": "SILENT_APK_INSTALL",
                "d": msg_clean,
            }

    return None


class FrameworkAuditCollector:
    def __init__(self, adb_bin: str, serial: str, registry: UidPackageRegistry):
        self._adb_bin = adb_bin
        self._serial = serial
        self._registry = registry
        self._stop_event = threading.Event()
        self._logcat_proc: Optional[subprocess.Popen] = None
        self._logcat_thread: Optional[threading.Thread] = None
        self._poll_thread: Optional[threading.Thread] = None
        self._hb_seq = 0
        self._prev_appops: Dict[Tuple[str, str], str] = {}
        self._prev_accessibility: Set[str] = set()
        self._prev_admins: Set[str] = set()

    def start(self, on_event: EventCallback) -> None:
        self._stop_event.clear()
        self._snapshot_initial_state()
        self._logcat_thread = threading.Thread(target=self._run_logcat, args=(on_event,), daemon=True)
        self._poll_thread = threading.Thread(target=self._run_dumpsys_poll, args=(on_event,), daemon=True)
        self._logcat_thread.start()
        self._poll_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._logcat_proc is not None:
            try:
                self._logcat_proc.terminate()
                self._logcat_proc.wait(timeout=3)
            except (OSError, subprocess.SubprocessError):
                pass
            self._logcat_proc = None
        for th in (self._logcat_thread, self._poll_thread):
            if th is not None:
                th.join(timeout=3.0)
        self._logcat_thread = None
        self._poll_thread = None

    def is_running(self) -> bool:
        return self._poll_thread is not None and self._poll_thread.is_alive()

    def _adb_dumpsys(self, service: str) -> str:
        try:
            proc = subprocess.run(
                [self._adb_bin, "-s", self._serial, "shell", "dumpsys", service],
                capture_output=True,
                text=True,
                timeout=DUMPSYS_CMD_TIMEOUT,
            )
            return proc.stdout or ""
        except (OSError, subprocess.SubprocessError):
            return ""

    def _snapshot_initial_state(self) -> None:
        self._prev_appops = parse_appops_snapshot(self._adb_dumpsys("appops"))
        self._prev_accessibility = parse_enabled_accessibility(self._adb_dumpsys("accessibility"))
        self._prev_admins = parse_device_admins(self._adb_dumpsys("device_policy"))

    def _emit_heartbeat(self, on_event: EventCallback, alive: int) -> None:
        self._hb_seq += 1
        line = json.dumps({"e": "hb", "s": "android_sys_audit", "q": self._hb_seq, "a": alive}, separators=(",", ":"))
        on_event("ebpf:android_sys_audit", line)

    def _run_logcat(self, on_event: EventCallback) -> None:
        cmd = [self._adb_bin, "-s", self._serial, "logcat", "-v", "epoch", "-T", "1", *LOGCAT_TAGS]
        try:
            self._logcat_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="replace",
            )
        except OSError:
            return
        assert self._logcat_proc.stdout is not None
        for raw in self._logcat_proc.stdout:
            if self._stop_event.is_set():
                break
            parsed = parse_logcat_line(raw, self._registry.get_target_package())
            if parsed is not None:
                on_event("android_sys:android_sys_audit", json.dumps(parsed, separators=(",", ":")))

    def _run_dumpsys_poll(self, on_event: EventCallback) -> None:
        self._emit_heartbeat(on_event, 1)
        last_hb = time.monotonic()
        last_poll = time.monotonic()
        while not self._stop_event.is_set():
            now = time.monotonic()
            if now - last_hb >= HEARTBEAT_INTERVAL_SECONDS:
                self._emit_heartbeat(on_event, 1)
                last_hb = now
            if now - last_poll >= DUMPSYS_POLL_SECONDS:
                self._poll_deltas(on_event)
                last_poll = now
            time.sleep(0.5)
        self._emit_heartbeat(on_event, 0)

    def _poll_deltas(self, on_event: EventCallback) -> None:
        ts = _utc_now_clock()
        cur_appops = parse_appops_snapshot(self._adb_dumpsys("appops"))
        for pkg, op_name, marker in diff_appops_snapshots(self._prev_appops, cur_appops):
            flag = APPOP_FLAGS_MAP.get(op_name, "SENSITIVE_APPOP")
            event = {
                "e": "and_sys",
                "ts": ts,
                "prov": PROVENANCE_ANDROID_SYS,
                "attr": ATTR_SYSTEM_AUDIT,
                "k": "appop_used",
                "pkg": pkg,
                "t": op_name,
                "f": flag,
                "d": _sanitize_text(marker, 80),
            }
            on_event("android_sys:android_sys_audit", json.dumps(event, separators=(",", ":")))
        self._prev_appops = cur_appops

        cur_acc = parse_enabled_accessibility(self._adb_dumpsys("accessibility"))
        for svc in sorted(cur_acc - self._prev_accessibility):
            event = {
                "e": "and_sys",
                "ts": ts,
                "prov": PROVENANCE_ANDROID_SYS,
                "attr": ATTR_SYSTEM_AUDIT,
                "k": "accessibility_enabled",
                "pkg": svc.split("/", 1)[0],
                "t": svc,
                "f": "ACCESSIBILITY_ABUSE",
                "d": "enabled_accessibility_service",
            }
            on_event("android_sys:android_sys_audit", json.dumps(event, separators=(",", ":")))
        self._prev_accessibility = cur_acc

        cur_admins = parse_device_admins(self._adb_dumpsys("device_policy"))
        for admin in sorted(cur_admins - self._prev_admins):
            event = {
                "e": "and_sys",
                "ts": ts,
                "prov": PROVENANCE_ANDROID_SYS,
                "attr": ATTR_SYSTEM_AUDIT,
                "k": "device_admin_enabled",
                "pkg": admin.split("/", 1)[0],
                "t": admin,
                "f": "DEVICE_ADMIN_ENABLED",
                "d": "active_device_admin",
            }
            on_event("android_sys:android_sys_audit", json.dumps(event, separators=(",", ":")))
        self._prev_admins = cur_admins
