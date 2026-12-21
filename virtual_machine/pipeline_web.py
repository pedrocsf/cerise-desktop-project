#!/usr/bin/env python3
import http.server
import json
import re
import subprocess
import threading
import queue
import time
import os
import sys
import urllib.request
import urllib.error
import urllib.parse
import socketserver
import socket
import pathlib
import zipfile
import io
import mimetypes
import shutil
import collections
import types
import inspect

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from log_watcher import (
    FINAL_REPORT_PROMPT_TEMPLATE,
    RagRetriever,
    build_process_tree_block,
    build_prompt_template,
    format_apk_context_block,
    format_incident_block,
    format_rag_block,
)
from android_sandbox.domain.entities import PLATFORM_ANDROID, PLATFORM_LINUX, VALID_PLATFORMS
from android_sandbox.presentation.controllers.android_api_controller import AndroidApiController
from batch_classification import (
    ClassificationContext,
    VERDICT_SAFE,
    VERDICT_SUSPICIOUS,
    VERDICT_THREAT,
    classify_batch_response,
    parse_raw_classification,
)
from batch_digest import BaselineProfile, build_digest
from final_report import (
    FinalReportError,
    FinalReportOptions,
    build_final_report_data,
    compute_batches_fingerprint,
    select_complete_batches,
)
from attack_mapping import map_attack
from search_enrichment import (
    enrich_automatic,
    enrich_manual,
    format_search_block,
    get_reputation_providers,
)
from report_pdf import (
    ReportBuildError,
    build_analysis_report,
    build_analysis_tex,
    build_final_report_tex,
    compile_latex_to_pdf,
)

SERIAL_PORTS_FILE = "serial_ports.list"
BATCH_INTERVAL = 30
OLLAMA_URL = "http://localhost:11434"
WEB_HOST = os.environ.get("MALTRACE_WEB_HOST", "127.0.0.1")
WEB_PORT = 8080
VNC_HOST = "127.0.0.1"
VNC_PORT = 5900
NOVNC_WS_PORT = 6080
NOVNC_DIR = "novnc"
TTYD_HOST = "127.0.0.1"
TTYD_PORT = 7682
VM_CONTROLLER_BIN = "vm_controller"
VM_ACTION_TIMEOUT = 30
DEMO_MODE = os.environ.get("MALTRACE_DEMO") == "1"
TTYD_ENABLED = os.environ.get("MALTRACE_TTYD") == "1"
QEMU_PID_FILE = "qemu_vm.pid"
VM_METRICS_MAXLEN = 90
VM_METRICS_INTERVAL = 2
VM_QCOW2_PATH = os.environ.get("MALTRACE_QCOW2_PATH", "/home/pedro/Downloads/cerise.qcow2")
VM_QMP_SOCKET = "qemu_qmp.sock"
QMP_TIMEOUT = 3
QMP_BUFFER_SIZE = 4096
SNAPSHOT_CMD_TIMEOUT = 120
SNAPSHOT_TAG_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SNAPSHOT_LINE_PATTERN = re.compile(
    r"^(\d+)\s+(\S+)\s+.+?\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(\S+)(?:\s+\d+)?\s*$"
)
VM_SHARED_DIRNAME = "vm_shared"
NETWORK_CHANNELS = {10}
LLM_PROVIDERS = ("ollama", "openai", "gemini", "claude")
CLAUDE_EFFORT_LEVELS = ("", "low", "medium", "high", "xhigh", "max")
DEFAULT_LLM_PROVIDER = "ollama"
DEFAULT_LLM_MODEL = "llama3.1:8b-instruct-q4_K_M"
ENV_LLM_PROVIDER = "MALTRACE_LLM_PROVIDER"
ENV_LLM_MODEL = "MALTRACE_LLM_MODEL"
ENV_LLM_EFFORT = "MALTRACE_LLM_EFFORT"
ENV_LLM_KEY_FILE = "MALTRACE_LLM_KEY_FILE"
INCIDENT_MAX_RECORDS = 5
INCIDENT_SUMMARY_MAX_CHARS = 600
INCIDENT_SUSPICIOUS_MIN_SEVERITY = 4
ANALYSIS_PATTERN = re.compile(r"ANALYSIS[\s*:]*(.*)", re.IGNORECASE | re.DOTALL)
APPENDED_WARNING_MARKER = "\n\n\u26a0"

FINAL_REPORT_STATUS_IDLE = "idle"
FINAL_REPORT_STATUS_GENERATING = "generating"
FINAL_REPORT_STATUS_READY = "ready"
FINAL_REPORT_STATUS_ERROR = "error"
FINAL_REPORT_FILENAME_PREFIX = "maltrace_session_report"

DEMO_FINAL_SYNTHESIS = (
    "EXECUTIVE_SUMMARY: Across the 10 completed batches of this session, MalTrace recorded two distinct high-severity "
    "malicious profiles: a multi-stage Linux post-exploitation and defense-evasion chain (Batches #2-#9, peaking at "
    "THREAT / Severity 5 Critical) and an isolated execution of the 32-bit Go ELF Ransomware.Rex binary WTEpZSFwgb "
    "(Batch #10, THREAT / Severity 4 High). Because three eBPF sensors were terminated with SIGKILL in Batch #8 and "
    "remained silent in Batch #9, visibility over sensitive files, logs, and persistence was degraded after Batch #8.\n"
    "ATTACK_CHAIN: 1. [Batch #2] Unprivileged user activity (vim, PID 3312, UID 1000) opened /etc/shadow (SUSPICIOUS, "
    "Severity 2).\n"
    "2. [Batch #3] Process cnfg_updater (PID 4821, PPID 4790) executed /tmp/.X11-unix/.cache/upd8r and escalated to "
    "root via setresuid(ruid=1000, euid=0, suid=0) without sudo or setuid binaries (THREAT, Severity 4).\n"
    "3. [Batch #4 -> #5] Child process upd8r (PID 4903, UID 0) loaded a fileless payload from memfd:a3f21c (deleted) "
    "with PROT_EXEC|PROT_WRITE and opened an outbound C2 beacon to 185.220.101.47:4444 (THREAT, Severity 5).\n"
    "4. [Batch #6] Parallel unprivileged tooling (curl, PID 5210, UID 1000) probed /var/run/docker.sock (SUSPICIOUS, "
    "Severity 3).\n"
    "5. [Batch #7 -> #9] The root upd8r process (PID 4903) truncated /var/log/auth.log and /home/cerise/.bash_history, "
    "killed three bpftrace sensors (log_tampering, sensitive_file_acess, persistence_activity) with SIGKILL, and "
    "triggered 15 rejected frames (12 bad_mac, 3 replay) on the terminated channel (THREAT, Severity 5).\n"
    "6. [Batch #10] Separately, chmod (PID 2072) and nohup (PID 2074) launched /tmp/rex_box/WTEpZSFwgb, which queried "
    "ipinfo.io, ipv4.icanhazip.com, and www.trackip.net via 127.0.0.53 (attributed directly to PID 2074 by dns_proc) "
    "to fingerprint the external IP before network isolation halted further scanning (THREAT, Severity 4).\n"
    "BEHAVIORAL_PROFILE: The primary chain exhibits root privilege escalation, fileless memory execution, C2 beaconing, "
    "anti-forensics log truncation, and active sensor tampering consistent with Linux cryptojacking and post-exploitation "
    "intrusion frameworks. Batch #10 exhibits worm and ransomware staging with external IP discovery consistent with "
    "Linux.Rex; outbound TCP scanning and C2 staging were prevented by sandbox network isolation.\n"
    "RECOMMENDATIONS: Isolate the affected host and block 185.220.101.47 immediately; preserve /tmp/.X11-unix/.cache/upd8r "
    "and /tmp/rex_box/WTEpZSFwgb for offline forensic inspection; inspect PID 4903, PID 4821, and PID 2074 process trees; "
    "audit /var/run/docker.sock permissions; and treat all telemetry after Batch #8 as partially blind until sensors are restored."
)


def _empty_final_report_state():
    return {
        "status": FINAL_REPORT_STATUS_IDLE,
        "fingerprint": "",
        "include_llm": True,
        "batch_ids": None,
        "generated_at": None,
        "duration": 0.0,
        "error": "",
        "synthesis_mode": "",
        "data": None,
        "tex": None,
        "pdf": None,
    }


def read_llm_key_file(path):
    try:
        with open(path, "r") as key_file:
            return key_file.read().strip()
    except OSError as error:
        print(f"[pipeline_web] ERROR: {ENV_LLM_KEY_FILE} could not be read ({path}): "
              f"{type(error).__name__}: {error.strerror or error}; the LLM API key stays empty", flush=True)
        return ""


def resolve_llm_provider_and_model(env):
    provider = env.get(ENV_LLM_PROVIDER, "").strip() or DEFAULT_LLM_PROVIDER
    model = env.get(ENV_LLM_MODEL, "").strip()
    if provider not in LLM_PROVIDERS:
        print(f"[pipeline_web] ERROR: invalid {ENV_LLM_PROVIDER}={provider!r}; using the default "
              f"{DEFAULT_LLM_PROVIDER}", flush=True)
        return DEFAULT_LLM_PROVIDER, DEFAULT_LLM_MODEL
    if model:
        return provider, model
    if provider == DEFAULT_LLM_PROVIDER:
        return provider, DEFAULT_LLM_MODEL
    print(f"[pipeline_web] ERROR: {ENV_LLM_MODEL} is required for provider {provider}; using the default "
          f"{DEFAULT_LLM_PROVIDER}", flush=True)
    return DEFAULT_LLM_PROVIDER, DEFAULT_LLM_MODEL


def resolve_llm_effort(env):
    effort = env.get(ENV_LLM_EFFORT, "").strip().lower()
    if effort in CLAUDE_EFFORT_LEVELS:
        return effort
    print(f"[pipeline_web] ERROR: invalid {ENV_LLM_EFFORT}={effort!r}; effort left at the default", flush=True)
    return ""


def load_llm_config_from_env(env=None):
    env = os.environ if env is None else env
    provider, model = resolve_llm_provider_and_model(env)
    effort = resolve_llm_effort(env)
    key_file = env.get(ENV_LLM_KEY_FILE, "").strip()
    api_key = read_llm_key_file(key_file) if key_file else ""
    print(f"[pipeline_web] LLM config from env: provider={provider} model={model} "
          f"effort={effort or 'default'} key={'set' if api_key else 'unset'}", flush=True)
    return {"provider": provider, "model": model, "api_key": api_key, "effort": effort}


class PipelineState:
    def __init__(self):
        self.ports = []
        self.host_ports = []
        self.supervisor_ports = []
        self.host_proc = None
        self.supervisor_procs = []
        self.host_running = False
        self.supervisor_running_count = 0
        self.vnc_proc = None
        self.vnc_running = False
        self.ttyd_proc = None
        self.vm_running = False
        self.vm_busy = False
        self.vm_last_error = ""
        self.vm_paused = False
        self.vm_last_restore = None
        self.vm_metrics = {
            "timestamps": collections.deque(maxlen=VM_METRICS_MAXLEN),
            "cpu": collections.deque(maxlen=VM_METRICS_MAXLEN),
            "mem_mb": collections.deque(maxlen=VM_METRICS_MAXLEN),
        }
        self.events = []
        self.current_batch = []
        self.batches = []
        self.batch_counter = 0
        self.external_batches = []
        self.external_counter = 0
        self.sse_clients = {}
        self.lock = threading.Lock()
        self.analysis_busy = False
        self.analysis_tokens = 0
        self.analysis_start_time = 0
        self.chat_busy = False
        self.chat_tokens = 0
        self.chat_start_time = 0
        self.start_time = time.time()
        self.total_events = 0
        self.last_event_time = None
        self.events_per_port = {}
        self.ebpf_count = 0
        self.network_count = 0
        self.hyde_degraded_count = 0
        self.baseline = {"profile": None, "batch_ids": []}
        self.llm_config = load_llm_config_from_env()
        self.monitor_pids = set()
        self.heartbeat_sensors = set()
        self.incident = {"records": [], "active": False}
        self.vm_config = {"ram_mb": 8192, "cpus": 6, "detonation": True,
                          "restore_snapshot": "", "module_lockdown": False}
        self.vm_module_lockdown_active = False
        self.target_platform = PLATFORM_LINUX
        self.detonation_t0 = None
        self.attack_config = {"enabled": False}
        self.search_config = {
            "mode": "disabled",
            "abuseipdb_api_key": "",
            "virustotal_api_key": "",
        }
        self.final_report = _empty_final_report_state()

    def get_status(self):
        with self.lock:
            return {
                "host_running": self.host_running,
                "supervisor_running": self.supervisor_running_count > 0,
                "ports": self.ports,
                "host_ports": self.host_ports,
                "supervisor_ports": self.supervisor_ports,
                "total_events": self.total_events,
                "current_batch_size": len(self.current_batch),
                "batch_count": self.batch_counter,
                "uptime": int(time.time() - self.start_time),
                "last_event_time": self.last_event_time,
                "analysis_busy": self.analysis_busy,
                "analysis_tokens": self.analysis_tokens,
                "analysis_elapsed": round(time.time() - self.analysis_start_time, 1) if self.analysis_busy else 0,
                "external_busy": external_channel.analysis_busy,
                "external_count": len(self.external_batches),
                "chat_busy": self.chat_busy,
                "chat_tokens": self.chat_tokens,
                "chat_elapsed": round(time.time() - self.chat_start_time, 1) if self.chat_busy else 0,
                "events_per_port": dict(self.events_per_port),
                "ebpf_count": self.ebpf_count,
                "network_count": self.network_count,
                "batch_interval": BATCH_INTERVAL,
                "llm_provider": self.llm_config["provider"],
                "llm_model": self.llm_config["model"],
                "search_mode": self.search_config["mode"],
                "attack_enabled": self.attack_config["enabled"],
                "rag_ready": rag_ready.is_set() and rag_retriever is not None,
                "hyde_degraded_count": self.hyde_degraded_count,
                "monitor_pids": sorted(self.monitor_pids),
                "heartbeat_sensors": sorted(self.heartbeat_sensors),
                "incident": {
                    "active": self.incident["active"],
                    "records": [record["batch_id"] for record in self.incident["records"]],
                },
                "baseline": {
                    "active": self.baseline["profile"] is not None,
                    "batch_ids": list(self.baseline["batch_ids"]),
                    "signatures": len(self.baseline["profile"]) if self.baseline["profile"] is not None else 0,
                },
                "vnc_running": self.vnc_running,
                "vnc_ws_port": NOVNC_WS_PORT,
                "vm_running": self.vm_running,
                "vm_busy": self.vm_busy,
                "vm_last_error": self.vm_last_error,
                "vm_paused": self.vm_paused,
                "vm_detonation": self.vm_config["detonation"],
                "vm_module_lockdown": {
                    "configured": self.vm_config["module_lockdown"],
                    "active": self.vm_module_lockdown_active,
                },
                "vm_last_restore": self.vm_last_restore,
                "platform": self.target_platform,
                "detonation_t0": self.detonation_t0,
                "android": android_controller.get_status_summary(),
                "demo_mode": DEMO_MODE,
                "ttyd_enabled": TTYD_ENABLED,
                "ttyd_url": f"http://{TTYD_HOST}:{TTYD_PORT}/" if TTYD_ENABLED else "",
            }


def ingest_android_telemetry_event(tag, display_line):
    if not display_line:
        return
    if ":" in tag:
        effective_source = tag.split(":", 1)[0]
    else:
        effective_source = "network" if _is_network_event(display_line) else "ebpf"
    now = time.time()
    with state.lock:
        state.total_events += 1
        state.last_event_time = now
        state.current_batch.append(f"[{tag}] {display_line}")
        state.events.append({
            "id": state.total_events,
            "timestamp": now,
            "port": tag,
            "source": effective_source,
            "data": display_line,
        })
        state.events_per_port[tag] = state.events_per_port.get(tag, 0) + 1
        if effective_source == "network":
            state.network_count += 1
        else:
            state.ebpf_count += 1
        ev_id = state.total_events
    broadcast_sse("event", {
        "id": ev_id,
        "timestamp": now,
        "port": tag,
        "source": effective_source,
        "data": display_line[:500],
    })


android_controller = AndroidApiController(
    state_dir=os.path.dirname(os.path.abspath(__file__)),
    on_telemetry_event=ingest_android_telemetry_event,
)

state = PipelineState()
external_channel = types.SimpleNamespace(analysis_busy=False, analysis_tokens=0, analysis_start_time=0)
external_queue = queue.Queue()
EXTERNAL_MAX_LINES = 5000
EXTERNAL_MAX_CHARS = 400000
EXTERNAL_ANALYSIS_LINES = 100
PROCESS_TREE_EVENTS = 100
UNPARSED_FALLBACK_SHARE = 0.5
EXTERNAL_FALLBACK_HEADER = "== RAW LOG TAIL (last {count} lines; most lines were not recognised as MalTrace telemetry) =="
BATCH_STATUS_COMPLETE = "complete"
REPORT_CACHE_KEY = "report_cache"
REPORT_MAX_CONCURRENT_BUILDS = 2
REPORT_BUILD_TIMEOUT_SECONDS = 30
REPORT_FORMAT_PDF = "pdf"
REPORT_FORMAT_TEX = "tex"
REPORT_SUFFIX_FORMATS = {
    "report.pdf": REPORT_FORMAT_PDF,
    "report.tex": REPORT_FORMAT_TEX,
}
REPORT_CONTENT_TYPES = {
    REPORT_FORMAT_PDF: "application/pdf",
    REPORT_FORMAT_TEX: "application/x-tex; charset=utf-8",
}
REPORT_ERROR_DETAILS_MAX_CHARS = 600
report_build_semaphore = threading.Semaphore(REPORT_MAX_CONCURRENT_BUILDS)

rag_retriever = None
rag_ready = threading.Event()


def load_ports():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    ports_path = os.path.join(script_dir, SERIAL_PORTS_FILE)
    if not os.path.exists(ports_path):
        return []
    entries = []
    with open(ports_path, "r") as f:
        for line in f:
            parts = line.strip().split()
            if len(parts) == 2:
                entries.append((parts[0], parts[1]))
    return entries


def spawn_process(binary_name, ports):
    script_dir = os.path.dirname(os.path.abspath(__file__))
    binary_path = os.path.join(script_dir, binary_name)
    if not os.path.exists(binary_path):
        print(f"[pipeline_web] Warning: {binary_path} not found, skipping")
        return None
    cmd = [binary_path] + ports
    proc = subprocess.Popen(cmd, cwd=script_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    return proc


def spawn_websockify():
    websockify_bin = shutil.which("websockify") or os.path.join(os.path.dirname(sys.executable), "websockify")
    cmd = [
        websockify_bin,
        f"{WEB_HOST}:{NOVNC_WS_PORT}",
        f"{VNC_HOST}:{VNC_PORT}",
    ]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        print("[pipeline_web] Warning: websockify not installed, VM screen panel will be unavailable")
        return None
    return proc


def spawn_ttyd():
    ttyd_bin = shutil.which("ttyd")
    if not ttyd_bin:
        print("[pipeline_web] Warning: ttyd not installed, host terminal panel will be unavailable")
        return None
    theme = json.dumps({
        "background": "#000000",
        "foreground": "#ffffff",
        "cursor": "#ffffff",
        "cursorAccent": "#000000",
        "selectionBackground": "#ffffff",
        "selectionForeground": "#000000",
        "black": "#000000",
        "white": "#ffffff",
        "brightBlack": "#000000",
        "brightWhite": "#ffffff",
    })
    cmd = [
        ttyd_bin,
        "-p", str(TTYD_PORT),
        "-i", TTYD_HOST,
        "-t", f"theme={theme}",
        "-W",
        "bash",
    ]
    return subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def clear_run_memory_locked():
    state.monitor_pids = set()
    state.heartbeat_sensors = set()
    state.incident = {"records": [], "active": False}


def clear_incident():
    with state.lock:
        state.incident = {"records": [], "active": False}


def start_listeners(entries):
    with state.lock:
        if state.host_running or state.supervisor_running_count > 0:
            return
        state.ports = [path for _, path in entries]
        state.host_ports = []
        state.supervisor_ports = []
        clear_run_memory_locked()
        for label, path in entries:
            channel = int("".join(filter(str.isdigit, label)) or "0")
            if channel in NETWORK_CHANNELS:
                state.supervisor_ports.append(path)
            else:
                state.host_ports.append(path)

    if state.host_ports:
        proc = spawn_process("host_listener", state.host_ports)
        if proc:
            state.host_proc = proc
            state.host_running = True
            print(f"[pipeline_web] host_listener spawned (PID {proc.pid})")
            threading.Thread(target=reader_thread, args=(proc, "ebpf", False), daemon=True).start()

    if state.supervisor_ports:
        for sp in state.supervisor_ports:
            proc = spawn_process("supervisor_listener", [sp])
            if proc:
                state.supervisor_procs.append(proc)
                state.supervisor_running_count += 1
                print(f"[pipeline_web] supervisor_listener spawned on {sp} (PID {proc.pid})")
                threading.Thread(target=reader_thread, args=(proc, "network", True), daemon=True).start()


def stop_listeners():
    procs = [state.host_proc] + state.supervisor_procs
    for proc in procs:
        if proc:
            proc.terminate()
    for proc in procs:
        if proc:
            proc.wait()
    with state.lock:
        state.host_proc = None
        state.supervisor_procs = []
        state.host_running = False
        state.supervisor_running_count = 0
        state.host_ports = []
        state.supervisor_ports = []
        state.ports = []


def run_vm_controller(action):
    script_dir = os.path.dirname(os.path.abspath(__file__))
    binary_path = os.path.join(script_dir, VM_CONTROLLER_BIN)
    env = os.environ.copy()
    with state.lock:
        env["CERISE_RAM_MB"] = str(state.vm_config["ram_mb"])
        env["CERISE_CPUS"] = str(state.vm_config["cpus"])
        detonation = state.vm_config["detonation"]
        module_lockdown = state.vm_config["module_lockdown"]
    if module_lockdown:
        env["CERISE_MODULE_LOCKDOWN"] = "1"
    else:
        env.pop("CERISE_MODULE_LOCKDOWN", None)
    if detonation:
        env["CERISE_DETONATION"] = "1"
    else:
        env.pop("CERISE_DETONATION", None)
    try:
        result = subprocess.run(
            [binary_path, action],
            cwd=script_dir,
            capture_output=True,
            text=True,
            timeout=VM_ACTION_TIMEOUT,
            env=env,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    output = (result.stdout + result.stderr).strip()
    return result.returncode == 0, output


def get_disk_size_gb():
    try:
        result = subprocess.run(
            ["qemu-img", "info", "--output=json", VM_QCOW2_PATH],
            capture_output=True, text=True, timeout=10,
        )
        info = json.loads(result.stdout)
        return round(info["virtual-size"] / (1024 ** 3), 1)
    except Exception:
        return None


def run_qemu_img_snapshot(args):
    try:
        result = subprocess.run(
            ["qemu-img", "snapshot", *args, VM_QCOW2_PATH],
            capture_output=True, text=True, timeout=SNAPSHOT_CMD_TIMEOUT,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    return result.returncode == 0, (result.stdout + result.stderr).strip()


def parse_snapshot_list(output):
    snapshots = []
    for line in output.splitlines():
        match = SNAPSHOT_LINE_PATTERN.match(line.strip())
        if not match:
            continue
        snapshots.append({
            "id": match.group(1),
            "tag": match.group(2),
            "date": match.group(3),
            "vm_clock": match.group(4),
        })
    return snapshots


def list_snapshots():
    ok, output = run_qemu_img_snapshot(["-l"])
    if not ok:
        return None, output
    return parse_snapshot_list(output), ""


def snapshot_exists(tag):
    snapshots, error = list_snapshots()
    if snapshots is None:
        return None, error
    return any(item["tag"] == tag for item in snapshots), ""


def qmp_command(command):
    script_dir = os.path.dirname(os.path.abspath(__file__))
    socket_path = os.path.join(script_dir, VM_QMP_SOCKET)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(QMP_TIMEOUT)
            sock.connect(socket_path)
            sock.recv(QMP_BUFFER_SIZE)
            for name in ("qmp_capabilities", command):
                sock.sendall(json.dumps({"execute": name}).encode("utf-8") + b"\n")
                reply = sock.recv(QMP_BUFFER_SIZE).decode("utf-8", errors="replace")
                if '"error"' in reply:
                    return False, reply.strip()
    except OSError as e:
        return False, str(e)
    return True, ""


GUEST_AUTOMOUNT_MARKER = ".guest_automount_configured"


def ensure_guest_automount():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    marker_path = os.path.join(script_dir, GUEST_AUTOMOUNT_MARKER)
    if os.path.exists(marker_path):
        return True
    virt_customize = shutil.which("virt-customize")
    if not virt_customize:
        print("[pipeline_web] virt-customize not installed, skipping guest auto-mount setup")
        return False
    print("[pipeline_web] Configuring guest auto-mount for the shared folder (one-time, VM disk offline)...")
    try:
        result = subprocess.run(
            [virt_customize, "-a", VM_QCOW2_PATH,
             "--run-command", "mkdir -p /mnt/shared",
             "--append-line", "/etc/fstab:cerise_share /mnt/shared 9p trans=virtio,version=9p2000.L,rw,_netdev,nofail 0 0"],
            capture_output=True, text=True, timeout=300,
        )
    except Exception as e:
        print(f"[pipeline_web] Guest auto-mount setup failed: {e}")
        return False
    if result.returncode != 0:
        print(f"[pipeline_web] Guest auto-mount setup failed: {(result.stdout + result.stderr).strip()}")
        return False
    with open(marker_path, "w") as f:
        f.write("1")
    print("[pipeline_web] Guest auto-mount configured: shared folder will appear at /mnt/shared inside the VM")
    return True


def vm_is_active():
    ok, output = run_vm_controller("status")
    return ok and "[ACTIVE]" in output


def read_qemu_pid():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    pid_path = os.path.join(script_dir, QEMU_PID_FILE)
    try:
        with open(pid_path) as f:
            return int(f.read().strip())
    except (FileNotFoundError, ValueError):
        return None


def sample_qemu_proc(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().split()
        utime, stime = int(fields[13]), int(fields[14])
        rss_kb = 0
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss_kb = int(line.split()[1])
                    break
        return utime + stime, rss_kb / 1024.0
    except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
        return None


def vm_metrics_thread():
    clk_tck = os.sysconf("SC_CLK_TCK")
    prev_ticks = None
    prev_time = None
    while True:
        time.sleep(VM_METRICS_INTERVAL)
        if DEMO_MODE or not state.vm_running:
            prev_ticks = None
            continue
        pid = android_controller.get_pid() if state.target_platform == PLATFORM_ANDROID else read_qemu_pid()
        sample = sample_qemu_proc(pid) if pid else None
        if sample is None:
            prev_ticks = None
            continue
        ticks, rss_mb = sample
        now = time.time()
        cpu_pct = 0.0
        if prev_ticks is not None:
            elapsed = now - prev_time
            if elapsed > 0:
                cpu_pct = round((ticks - prev_ticks) / clk_tck / elapsed * 100, 1)
        prev_ticks, prev_time = ticks, now
        with state.lock:
            state.vm_metrics["timestamps"].append(now)
            state.vm_metrics["cpu"].append(cpu_pct)
            state.vm_metrics["mem_mb"].append(round(rss_mb, 1))


def vm_start_worker():
    with state.lock:
        if state.vm_running or state.vm_busy:
            return
        state.vm_busy = True
        state.vm_paused = False
        state.vm_last_error = ""
        platform = state.target_platform
        restore_tag = state.vm_config["restore_snapshot"]
        module_lockdown_used = state.vm_config["module_lockdown"]
        state.detonation_t0 = None
        clear_run_memory_locked()
    broadcast_sse("vm_status", {"vm_running": False, "vm_busy": True, "platform": platform})

    if platform == PLATFORM_ANDROID:
        ok, output = android_controller.start_sandbox()
        with state.lock:
            state.vm_busy = False
            if ok:
                state.vm_running = True
                state.host_running = True
                state.supervisor_running_count = 1
            else:
                state.vm_last_error = output
        print(f"[pipeline_web] Android AVD start {'succeeded' if ok else 'failed: ' + output}")
        broadcast_sse("vm_status", {"vm_running": state.vm_running, "vm_busy": False, "platform": platform})
        return

    if restore_tag:
        restored, restore_output = run_qemu_img_snapshot(["-a", restore_tag])
        if not restored:
            with state.lock:
                state.vm_busy = False
                state.vm_last_error = f"snapshot restore failed: {restore_output}"
            broadcast_sse("vm_status", {"vm_running": False, "vm_busy": False})
            return
        with state.lock:
            state.vm_last_restore = {"tag": restore_tag, "at": time.time()}

    ensure_guest_automount()

    ok, output = run_vm_controller("start")
    if ok:
        entries = load_ports()
        if entries:
            start_listeners(entries)
            with state.lock:
                state.vm_running = True
                state.vm_module_lockdown_active = module_lockdown_used
        else:
            ok = False
            output = "VM started but no serial ports were detected"

    with state.lock:
        state.vm_busy = False
        if not ok:
            state.vm_last_error = output
    print(f"[pipeline_web] VM start {'succeeded' if ok else 'failed: ' + output}")
    broadcast_sse("vm_status", {"vm_running": state.vm_running, "vm_busy": False})


def vm_stop_worker():
    with state.lock:
        if not state.vm_running or state.vm_busy:
            return
        state.vm_busy = True
        platform = state.target_platform
    broadcast_sse("vm_status", {"vm_running": True, "vm_busy": True, "platform": platform})

    if platform == PLATFORM_ANDROID:
        ok, output = android_controller.stop_sandbox()
        with state.lock:
            state.host_running = False
            state.supervisor_running_count = 0
    else:
        stop_listeners()
        ok, output = run_vm_controller("stop")

    with state.lock:
        state.vm_running = False
        state.vm_module_lockdown_active = False
        state.vm_busy = False
        state.vm_paused = False
        state.vm_metrics["timestamps"].clear()
        state.vm_metrics["cpu"].clear()
        state.vm_metrics["mem_mb"].clear()
        if not ok:
            state.vm_last_error = output
    print(f"[pipeline_web] VM stop {'succeeded' if ok else 'failed: ' + output}")
    broadcast_sse("vm_status", {"vm_running": False, "vm_busy": False})


def broadcast_sse(event_type, data):
    message = f"event: {event_type}\ndata: {json.dumps(data)}\n\n"
    encoded = message.encode("utf-8")
    dead_clients = []
    with state.lock:
        for cid, wfile in state.sse_clients.items():
            try:
                wfile.write(encoded)
                wfile.flush()
            except Exception:
                dead_clients.append(cid)
        for cid in dead_clients:
            del state.sse_clients[cid]


def _is_network_event(text):
    return '"packet_number"' in text or '"ethernet"' in text


def reader_thread(proc, source_label, is_supervisor=False):
    for raw_line in iter(proc.stdout.readline, b""):
        try:
            line = raw_line.decode("utf-8", errors="replace").strip()
        except Exception:
            continue
        if not line:
            continue

        port_tag = None
        display_line = line
        if line.startswith("[") and "]" in line:
            bracket_end = line.index("]")
            port_tag = line[1:bracket_end]
            display_line = line[bracket_end + 2:]

        effective_source = "network" if _is_network_event(display_line) else source_label
        tag = f"{effective_source}:{port_tag}" if port_tag else effective_source

        with state.lock:
            state.total_events += 1
            state.last_event_time = time.time()
            state.current_batch.append(f"[{tag}] {display_line}")
            state.events.append({
                "id": state.total_events,
                "timestamp": time.time(),
                "port": tag,
                "source": effective_source,
                "data": display_line
            })
            state.events_per_port[tag] = state.events_per_port.get(tag, 0) + 1
            if effective_source == "network":
                state.network_count += 1
            else:
                state.ebpf_count += 1

        broadcast_sse("event", {
            "id": state.total_events,
            "timestamp": time.time(),
            "port": tag,
            "source": effective_source,
            "data": display_line[:500]
        })

    with state.lock:
        if is_supervisor:
            state.supervisor_running_count = max(0, state.supervisor_running_count - 1)
            still_running = state.supervisor_running_count > 0
        else:
            state.host_running = False
            still_running = False
    broadcast_sse("listener_status", {"source": source_label, "running": still_running})


CLAUDE_MAX_TOKENS = 16000


def _llm_ollama(prompt, model, on_token, on_done):
    data = {"model": model, "prompt": prompt, "stream": True, "options": {"temperature": 0.0}}
    try:
        req = urllib.request.Request(
            f"{OLLAMA_URL}/api/generate",
            data=json.dumps(data).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        full = []
        with urllib.request.urlopen(req) as resp:
            for raw in resp:
                try:
                    chunk = json.loads(raw.decode("utf-8"))
                except Exception:
                    continue
                token = chunk.get("response", "")
                if token:
                    full.append(token)
                    on_token(token)
                if chunk.get("done", False):
                    break
        on_done("".join(full), None)
    except Exception as e:
        print(f"[pipeline_web] Ollama error: {e}", flush=True)
        on_done(None, str(e))


def _llm_openai_compat(prompt, model, api_key, base_url, on_token, on_done):
    messages = [{"role": "user", "content": prompt}]

    def attempt(send_temperature):
        data = {"model": model, "messages": messages, "stream": True}
        if send_temperature:
            data["temperature"] = 0.0
        req = urllib.request.Request(
            base_url,
            data=json.dumps(data).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        )
        full = []
        with urllib.request.urlopen(req) as resp:
            for raw in resp:
                line = raw.decode("utf-8").strip()
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if payload == "[DONE]":
                    break
                try:
                    chunk = json.loads(payload)
                except Exception:
                    continue
                token = (chunk.get("choices") or [{}])[0].get("delta", {}).get("content", "")
                if token:
                    full.append(token)
                    on_token(token)
        return "".join(full)

    try:
        try:
            on_done(attempt(True), None)
        except urllib.error.HTTPError as e:
            body = e.read().decode("utf-8", "replace")
            if e.code != 400 or "temperature" not in body:
                raise RuntimeError(f"HTTP {e.code}: {body[:300]}")
            print(f"[pipeline_web] {model} rejects temperature; retrying without it", flush=True)
            on_done(attempt(False), None)
    except Exception as e:
        print(f"[pipeline_web] LLM error ({base_url}): {e}", flush=True)
        on_done(None, str(e))


def _llm_claude(prompt, model, api_key, effort, on_token, on_done):
    messages = [{"role": "user", "content": prompt}]
    data = {"model": model, "max_tokens": CLAUDE_MAX_TOKENS, "messages": messages, "stream": True}
    if effort:
        data["output_config"] = {"effort": effort}
    try:
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=json.dumps(data).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
            },
        )
        full = []
        stop_reason = None
        stop_details = None
        input_tokens = None
        output_tokens = None
        with urllib.request.urlopen(req) as resp:
            for raw in resp:
                line = raw.decode("utf-8").strip()
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                try:
                    chunk = json.loads(payload)
                except Exception:
                    continue
                event_type = chunk.get("type")
                if event_type == "content_block_delta":
                    delta = chunk.get("delta", {})
                    if delta.get("type") == "text_delta":
                        token = delta.get("text", "")
                        if token:
                            full.append(token)
                            on_token(token)
                elif event_type == "message_start":
                    usage = chunk.get("message", {}).get("usage", {})
                    input_tokens = usage.get("input_tokens", input_tokens)
                elif event_type == "message_delta":
                    delta = chunk.get("delta", {})
                    stop_reason = delta.get("stop_reason", stop_reason)
                    stop_details = delta.get("stop_details") or chunk.get("stop_details") or stop_details
                    usage = chunk.get("usage", {})
                    output_tokens = usage.get("output_tokens", output_tokens)
                elif event_type == "error":
                    detail = chunk.get("error", {})
                    raise RuntimeError(f"Claude stream error ({detail.get('type')}): {detail.get('message')}")
        print(f"[pipeline_web] Claude usage: model={model} effort={effort or 'default'} "
              f"in={input_tokens} out={output_tokens} stop={stop_reason}", flush=True)
        if stop_reason == "refusal":
            details = stop_details or {}
            on_done(None, f"Claude refusal (category={details.get('category')}): {details.get('explanation')}")
            return
        if stop_reason == "max_tokens":
            print(f"[pipeline_web] Claude hit max_tokens={CLAUDE_MAX_TOKENS}; response may be truncated", flush=True)
        text = "".join(full)
        if not text:
            on_done(None, f"Claude returned no text (stop={stop_reason}, out={output_tokens})")
            return
        on_done(text, None)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        message = body[:500]
        try:
            message = json.loads(body).get("error", {}).get("message", message)
        except Exception:
            pass
        print(f"[pipeline_web] Claude HTTP {e.code}: {message}", flush=True)
        on_done(None, f"Claude HTTP {e.code}: {message}")
    except Exception as e:
        print(f"[pipeline_web] Claude error: {e}", flush=True)
        on_done(None, str(e))


def send_to_llm(prompt, on_token, on_done):
    cfg = state.llm_config
    provider = cfg["provider"]
    model = cfg["model"]
    api_key = cfg["api_key"]

    if provider == "ollama":
        _llm_ollama(prompt, model, on_token, on_done)
    elif provider == "openai":
        _llm_openai_compat(prompt, model, api_key,
                           "https://api.openai.com/v1/chat/completions", on_token, on_done)
    elif provider == "gemini":
        _llm_openai_compat(prompt, model, api_key,
                           "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
                           on_token, on_done)
    elif provider == "claude":
        _llm_claude(prompt, model, api_key, cfg.get("effort", ""), on_token, on_done)
    else:
        on_done(None, f"Unknown provider: {provider}")


def _llm_sync(prompt):
    out = {}
    send_to_llm(prompt, lambda _token: None, lambda text, err: out.update({"text": text}))
    return out.get("text")


def _llm_sync_strict(prompt):
    out = {}
    send_to_llm(prompt, lambda _token: None, lambda text, err: out.update({"text": text, "error": err}))
    if out.get("error"):
        raise RuntimeError(out["error"])
    return out.get("text")


def _llm_sync_with_error(prompt):
    out = {"text": None, "error": None}
    send_to_llm(prompt, lambda _token: None, lambda text, err: out.update({"text": text, "error": err}))
    return out["text"], out["error"]


def init_rag_thread():
    global rag_retriever
    try:
        rag_retriever = RagRetriever(hyde_llm=_llm_sync_strict)
    except Exception as e:
        print(f"[pipeline_web] RAG retriever failed to initialize: {e}", flush=True)
    finally:
        rag_ready.set()
        broadcast_sse("rag_status", {"ready": rag_retriever is not None})


def fetch_ollama_models():
    try:
        req = urllib.request.Request(f"{OLLAMA_URL}/api/tags")
        with urllib.request.urlopen(req, timeout=3) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return [m["name"] for m in data.get("models", [])]
    except Exception:
        return []


analysis_queue = queue.Queue()


def analysis_worker_thread():
    while True:
        item = analysis_queue.get()
        if item is None:
            break
        batch, force_manual_search = item
        try:
            run_analysis(batch, force_manual_search=force_manual_search)
        except Exception as e:
            print(f"[pipeline_web] Analysis worker error: {e}", flush=True)
        analysis_queue.task_done()


def external_worker_thread():
    while True:
        item = external_queue.get()
        if item is None:
            break
        batch, force_manual_search = item
        try:
            run_analysis(batch, force_manual_search=force_manual_search, external=True)
        except Exception as e:
            print(f"[pipeline_web] External analysis worker error: {e}", flush=True)
        external_queue.task_done()


def create_external_batch(label, text):
    lines = [ln.rstrip() for ln in text.splitlines() if ln.strip()]
    with state.lock:
        state.external_counter += 1
        batch = {
            "id": state.external_counter,
            "label": label or f"External #{state.external_counter}",
            "timestamp": time.time(),
            "events": lines,
            "event_count": len(lines),
            "analyzed_events": len(lines),
            "response": "",
            "status": "queued",
            "tokens": 0,
            "duration": 0,
        }
        state.external_batches.append(batch)
    broadcast_sse("ext_batch_created", {
        "id": batch["id"],
        "label": batch["label"],
        "timestamp": batch["timestamp"],
        "event_count": batch["event_count"],
        "analyzed_events": batch["analyzed_events"],
        "status": "queued",
    })
    external_queue.put((batch, False))
    return batch


def batch_timer_thread():
    while True:
        time.sleep(1)
        if not (state.host_running or state.supervisor_running_count > 0):
            continue

        if state.vm_paused:
            continue

        elapsed = time.time() - (state.batches[-1]["timestamp"] if state.batches else state.start_time)
        if elapsed < BATCH_INTERVAL:
            continue

        with state.lock:
            if not state.current_batch:
                continue
            state.batch_counter += 1
            now_ts = time.time()
            platform = state.target_platform
            batch = {
                "id": state.batch_counter,
                "timestamp": now_ts,
                "platform": platform,
                "post_t0": bool(state.detonation_t0 is not None and now_ts >= state.detonation_t0),
                "events": list(state.current_batch),
                "event_count": len(state.current_batch),
                "response": "",
                "status": "queued",
                "tokens": 0,
                "duration": 0,
            }
            if platform == PLATFORM_ANDROID:
                batch["android_context"] = android_controller.build_batch_context()
            state.batches.append(batch)
            state.current_batch = []

        broadcast_sse("batch_created", {
            "id": batch["id"],
            "timestamp": batch["timestamp"],
            "platform": batch["platform"],
            "post_t0": batch["post_t0"],
            "event_count": batch["event_count"],
            "status": "queued"
        })

        analysis_queue.put((batch, False))


_CLAIM_PATTERNS = {
    "pid": re.compile(r"\bp{0,2}pid\b[^0-9\n]{0,10}(\d+)", re.IGNORECASE),
    "uid": re.compile(r"\buid\b[^0-9\n]{0,10}(\d+)", re.IGNORECASE),
    "port": re.compile(r"\b(?:src|dst)?_?port\b[^0-9\n]{0,10}(\d+)", re.IGNORECASE),
}
_SHARED_PATTERNS = {
    "ip": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "path": re.compile(r"(?<!\d)/(?=[\w.\-/]*[A-Za-z])(?:[\w.\-]+/)*[\w.\-]*[\w\-]"),
    "hash": re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b"),
}
_ANY_NUMBER = re.compile(r"\b\d+\b")


def extract_claims(text):
    facts = {label: set(pattern.findall(text)) for label, pattern in _CLAIM_PATTERNS.items()}
    facts.update({label: set(pattern.findall(text)) for label, pattern in _SHARED_PATTERNS.items()})
    return facts


def extract_ground_truth(text):
    any_numbers = set(_ANY_NUMBER.findall(text))
    facts = {label: any_numbers for label in _CLAIM_PATTERNS}
    facts.update({label: set(pattern.findall(text)) for label, pattern in _SHARED_PATTERNS.items()})
    return facts


def check_factual_consistency(batch_data, analysis_text):
    ground_truth = extract_ground_truth(batch_data)
    claimed = extract_claims(analysis_text)
    warnings = []
    for label, claimed_values in claimed.items():
        for value in sorted(claimed_values - ground_truth.get(label, set())):
            warnings.append(f"{label.upper()} {value}")
    return warnings


class BaselineError(ValueError):
    pass


def current_baseline_profile():
    with state.lock:
        return state.baseline["profile"]


def capture_baseline(batch_ids):
    with state.lock:
        complete = {b["id"]: b["events"] for b in state.batches if b["status"] == BATCH_STATUS_COMPLETE}
    if batch_ids is None:
        selected = sorted(complete)
    else:
        missing = sorted({batch_id for batch_id in batch_ids if batch_id not in complete})
        if missing:
            raise BaselineError(f"Batches not found or not complete: {missing}")
        selected = sorted(set(batch_ids))
    if not selected:
        raise BaselineError("No complete batches available to capture a baseline")
    profile = BaselineProfile.from_events(line for batch_id in selected for line in complete[batch_id])
    with state.lock:
        state.baseline = {"profile": profile, "batch_ids": selected}
    return selected, len(profile)


def clear_baseline():
    with state.lock:
        state.baseline = {"profile": None, "batch_ids": []}


def parse_baseline_batch_ids(data):
    if not isinstance(data, dict):
        raise BaselineError("Body must be a JSON object")
    batch_ids = data.get("batch_ids")
    if batch_ids is None:
        return None
    if not isinstance(batch_ids, list) or any(isinstance(item, bool) or not isinstance(item, int) for item in batch_ids):
        raise BaselineError("batch_ids must be a list of integers")
    return batch_ids


def is_mostly_unparsed(stats):
    return stats["total"] > 0 and stats["unparsed"] / stats["total"] > UNPARSED_FALLBACK_SHARE


def build_analysis_text(events, digest, external):
    if not (external and is_mostly_unparsed(digest.stats)):
        return digest.text
    tail = events[-EXTERNAL_ANALYSIS_LINES:]
    return "\n".join([digest.text, EXTERNAL_FALLBACK_HEADER.format(count=len(tail)), *tail])


def unique_lines_text(events):
    return "\n".join(dict.fromkeys(events))


def _public_batch_dict(batch):
    return {k: v for k, v in batch.items() if k != REPORT_CACHE_KEY}


def _public_llm_info_locked():
    return {k: v for k, v in state.llm_config.items() if k != "api_key"}


def _find_batch_locked(batch_id, external):
    collection = state.external_batches if external else state.batches
    return next((b for b in collection if b["id"] == batch_id), None)


def _get_cached_report(batch_id, external, expected_response, fmt):
    with state.lock:
        batch = _find_batch_locked(batch_id, external)
        if batch is None or batch.get("response") != expected_response:
            return None
        return (batch.get(REPORT_CACHE_KEY) or {}).get(fmt)


def _store_report_cache(batch_id, external, expected_response, updates):
    with state.lock:
        batch = _find_batch_locked(batch_id, external)
        if batch is None:
            return
        if batch.get("status") != BATCH_STATUS_COMPLETE:
            return
        if batch.get("response") != expected_response:
            return
        cache = batch.setdefault(REPORT_CACHE_KEY, {})
        cache.update(updates)


def _eligible_final_report_counts_locked():
    counts = {
        "total_complete": 0,
        "threat": 0,
        "suspicious": 0,
        "safe": 0,
        "unknown": 0,
    }
    for batch in state.batches:
        if batch.get("status") != BATCH_STATUS_COMPLETE:
            continue
        counts["total_complete"] += 1
        cls = batch.get("classification")
        if isinstance(cls, dict) and cls.get("verdict"):
            verdict = str(cls["verdict"]).upper()
        else:
            verdict = parse_raw_classification(batch.get("response") or "").verdict
        if verdict == VERDICT_THREAT:
            counts["threat"] += 1
        elif verdict == VERDICT_SUSPICIOUS:
            counts["suspicious"] += 1
        elif verdict == VERDICT_SAFE:
            counts["safe"] += 1
        else:
            counts["unknown"] += 1
    return counts


def _current_final_fingerprint_locked(batch_ids=None, include_llm=True):
    try:
        return compute_batches_fingerprint(state.batches, batch_ids=batch_ids, include_llm=include_llm)
    except FinalReportError:
        return ""


def get_final_report_status():
    with state.lock:
        fr = state.final_report
        counts = _eligible_final_report_counts_locked()
        current_fp = _current_final_fingerprint_locked(
            batch_ids=fr["batch_ids"],
            include_llm=fr["include_llm"],
        )
        stale = (
            fr["status"] == FINAL_REPORT_STATUS_READY
            and bool(fr["fingerprint"])
            and current_fp != fr["fingerprint"]
        )
        data = fr["data"]
        run_cls = data.get("run_classification") if isinstance(data, dict) else None
        flagged_count = len(data.get("flagged_batch_ids") or []) if isinstance(data, dict) else (counts["threat"] + counts["suspicious"])
        warnings = list(data.get("synthesis_factual_warnings") or []) if isinstance(data, dict) else []
        return {
            "status": fr["status"],
            "stale": stale,
            "include_llm": fr["include_llm"],
            "batch_ids": list(fr["batch_ids"]) if fr["batch_ids"] is not None else None,
            "generated_at": fr["generated_at"],
            "duration": fr["duration"],
            "error": fr["error"],
            "synthesis_mode": fr["synthesis_mode"],
            "has_tex": fr["tex"] is not None,
            "has_pdf": fr["pdf"] is not None,
            "eligible_counts": counts,
            "flagged_count": flagged_count,
            "run_classification": run_cls,
            "synthesis_factual_warnings": warnings,
        }


def _final_report_worker(snapshots, llm_info, fingerprint, include_llm, batch_ids):
    started = time.time()
    try:
        preset = DEMO_FINAL_SYNTHESIS if (DEMO_MODE and batch_ids is None) else None
        options = FinalReportOptions(
            batch_ids=batch_ids,
            include_llm=include_llm,
            llm_info=llm_info,
            llm_caller=_llm_sync_with_error if include_llm else None,
            prompt_template=FINAL_REPORT_PROMPT_TEMPLATE if include_llm else None,
            factual_checker=check_factual_consistency,
            preset_synthesis=preset,
        )
        report_data = build_final_report_data(snapshots, options)
        tex_source = build_final_report_tex(report_data)
        duration = round(time.time() - started, 2)
        with state.lock:
            state.final_report.update({
                "status": FINAL_REPORT_STATUS_READY,
                "fingerprint": fingerprint,
                "include_llm": include_llm,
                "batch_ids": list(batch_ids) if batch_ids is not None else None,
                "generated_at": report_data["generated_at"],
                "duration": duration,
                "error": "",
                "synthesis_mode": report_data["synthesis_mode"],
                "data": report_data,
                "tex": tex_source,
                "pdf": None,
            })
        broadcast_sse("final_report_done", get_final_report_status())
    except Exception as exc:
        duration = round(time.time() - started, 2)
        with state.lock:
            state.final_report.update({
                "status": FINAL_REPORT_STATUS_ERROR,
                "duration": duration,
                "error": str(exc),
                "data": None,
                "tex": None,
                "pdf": None,
            })
        broadcast_sse("final_report_error", get_final_report_status())


def start_final_report_generation(include_llm=True, batch_ids=None):
    with state.lock:
        selected = select_complete_batches(state.batches, batch_ids=batch_ids)
        if not selected:
            raise FinalReportError("No completed batches available to build a session report")
        fingerprint = compute_batches_fingerprint(state.batches, batch_ids=batch_ids, include_llm=include_llm)
        fr = state.final_report
        if fr["status"] == FINAL_REPORT_STATUS_GENERATING:
            return FINAL_REPORT_STATUS_GENERATING
        if (
            fr["status"] == FINAL_REPORT_STATUS_READY
            and fr["fingerprint"] == fingerprint
            and fr["tex"] is not None
        ):
            return FINAL_REPORT_STATUS_READY
        snapshots = [_public_batch_dict(b) for b in selected]
        llm_info = _public_llm_info_locked()
        state.final_report.update({
            "status": FINAL_REPORT_STATUS_GENERATING,
            "fingerprint": fingerprint,
            "include_llm": bool(include_llm),
            "batch_ids": list(batch_ids) if batch_ids is not None else None,
            "error": "",
        })
    broadcast_sse("final_report_start", get_final_report_status())
    threading.Thread(
        target=_final_report_worker,
        args=(snapshots, llm_info, fingerprint, bool(include_llm), batch_ids),
        daemon=True,
    ).start()
    return FINAL_REPORT_STATUS_GENERATING


def parse_final_report_request(data):
    if not isinstance(data, dict):
        raise FinalReportError("Body must be a JSON object")
    include_llm = data.get("include_llm", True)
    if not isinstance(include_llm, bool):
        raise FinalReportError("include_llm must be a boolean")
    batch_ids = data.get("batch_ids")
    if batch_ids is not None:
        if not isinstance(batch_ids, list) or any(
            isinstance(item, bool) or not isinstance(item, int) for item in batch_ids
        ):
            raise FinalReportError("batch_ids must be a list of integers")
    return include_llm, batch_ids


def _parse_report_route(path_only):
    if not path_only.startswith("/"):
        return None
    parts = path_only[1:].split("/")
    if len(parts) != 4 or parts[0] != "api":
        return None
    if parts[1] not in ("batch", "external"):
        return None
    fmt = REPORT_SUFFIX_FORMATS.get(parts[3])
    if fmt is None:
        return None
    return parts[2], fmt, parts[1] == "external"


def fail_batch(batch, error, sse):
    with state.lock:
        batch["response"] = f"Error: could not build the batch summary: {type(error).__name__}: {error}"
        batch["status"] = "error"
        batch["factual_warnings"] = []
        batch["attack"] = None
        batch["classification"] = None
        batch.pop(REPORT_CACHE_KEY, None)
    sse("analysis_done", {
        "batch_id": batch["id"],
        "status": batch["status"],
        "duration": 0,
        "tokens": 0,
        "response": batch["response"],
        "factual_warnings": [],
        "attack": None,
        "classification": None,
    })


def digest_accepts_monitor_pids():
    return "known_monitor_pids" in inspect.signature(build_digest).parameters


def digest_accepts_expected_sensors():
    return "expected_sensors" in inspect.signature(build_digest).parameters


def digest_accepts_platform():
    return "platform" in inspect.signature(build_digest).parameters


def build_main_digest(events, platform=PLATFORM_LINUX):
    baseline_profile = current_baseline_profile()
    if not digest_accepts_monitor_pids():
        return build_digest(events, baseline=baseline_profile)
    with state.lock:
        known_monitor_pids = frozenset(state.monitor_pids)
        expected_sensors = frozenset(state.heartbeat_sensors)
    if not digest_accepts_expected_sensors():
        return build_digest(events, baseline=baseline_profile, known_monitor_pids=known_monitor_pids)
    if digest_accepts_platform():
        return build_digest(
            events,
            baseline=baseline_profile,
            known_monitor_pids=known_monitor_pids,
            expected_sensors=expected_sensors,
            platform=platform,
        )
    return build_digest(
        events, baseline=baseline_profile, known_monitor_pids=known_monitor_pids, expected_sensors=expected_sensors,
    )


def accumulate_heartbeat_sensors(stats):
    seen = stats.get("heartbeat_sensors", [])
    if not seen:
        return
    with state.lock:
        state.heartbeat_sensors.update(str(name) for name in seen)


def accumulate_monitor_pids(stats):
    discovered = stats.get("monitor_pids", [])
    if not discovered:
        return
    with state.lock:
        state.monitor_pids.update(int(pid) for pid in discovered)


def parse_analysis_fields(text):
    raw = parse_raw_classification(text)
    analysis_match = ANALYSIS_PATTERN.search(text or "")
    analysis = analysis_match.group(1).split(APPENDED_WARNING_MARKER)[0] if analysis_match else ""
    return raw.verdict, raw.severity, " ".join(analysis.split())


def is_incident_verdict(verdict, severity):
    if verdict == VERDICT_THREAT:
        return True
    return verdict == VERDICT_SUSPICIOUS and severity is not None and severity >= INCIDENT_SUSPICIOUS_MIN_SEVERITY


def record_incident(batch_id, text, classification=None):
    parsed_verdict, parsed_severity, analysis = parse_analysis_fields(text)
    if isinstance(classification, dict):
        verdict = classification.get("verdict")
        severity = classification.get("severity")
        confidence = classification.get("confidence")
    else:
        verdict = parsed_verdict
        severity = parsed_severity
        confidence = None
    if not is_incident_verdict(verdict, severity):
        return
    record = {
        "batch_id": batch_id,
        "verdict": verdict,
        "severity": severity if severity is not None else 0,
        "confidence": confidence,
        "time": time.time(),
        "summary": analysis[:INCIDENT_SUMMARY_MAX_CHARS],
    }
    with state.lock:
        state.incident["records"] = (state.incident["records"] + [record])[-INCIDENT_MAX_RECORDS:]
        state.incident["active"] = True


def incident_context_text():
    with state.lock:
        records = list(state.incident["records"])
    return format_incident_block(records)


def run_analysis(batch, force_manual_search=False, external=False):
    chan = external_channel if external else state
    sse = (lambda name, data: broadcast_sse("ext_" + name, data)) if external else broadcast_sse
    with state.lock:
        batch.pop(REPORT_CACHE_KEY, None)
        platform = batch.get("platform") or (PLATFORM_LINUX if external else state.target_platform)
    try:
        if external:
            digest = build_digest(batch["events"], baseline=None, platform=platform) if digest_accepts_platform() else build_digest(batch["events"], baseline=None)
        else:
            digest = build_main_digest(batch["events"], platform=platform)
            accumulate_monitor_pids(digest.stats)
            accumulate_heartbeat_sensors(digest.stats)
    except Exception as error:
        fail_batch(batch, error, sse)
        raise
    analysis_text = build_analysis_text(batch["events"], digest, external)
    evidence_text = unique_lines_text(batch["events"])
    apk_profile = (batch.get("android_context") or {}).get("apk_profile") if platform == PLATFORM_ANDROID else None
    apk_context = format_apk_context_block(apk_profile) if platform == PLATFORM_ANDROID else ""
    factual_sources = digest.text + "\n" + evidence_text + ("\n" + apk_context if apk_context else "")
    process_tree = build_process_tree_block(batch["events"][-PROCESS_TREE_EVENTS:])

    with state.lock:
        chan.analysis_busy = True
        chan.analysis_tokens = 0
        chan.analysis_start_time = time.time()
        batch["status"] = "analyzing"
        batch["platform"] = platform
        batch["digest_text"] = digest.text
        batch["digest_stats"] = digest.stats
        batch["llm_provider"] = state.llm_config.get("provider", "")
        batch["llm_model"] = state.llm_config.get("model", "")
        batch.pop(REPORT_CACHE_KEY, None)

    sse("analysis_start", {"batch_id": batch["id"]})

    rag_ready.wait()
    if rag_retriever is not None:
        retrieval = rag_retriever.retrieve_context(analysis_text, platform=platform)
    else:
        retrieval = {
            "context": "RAG context is unavailable due to an initialization error.",
            "category": "UNKNOWN",
            "confidence": "NONE",
            "score": 0.0,
            "dense_similarity": 0.0,
            "hyde_degraded": False,
        }

    attack_enabled = state.attack_config["enabled"]
    hyde_degraded = bool(retrieval.get("hyde_degraded"))
    with state.lock:
        batch["rag"] = {
            "category": retrieval["category"],
            "confidence": retrieval["confidence"],
            "score": round(float(retrieval["score"]), 2),
            "dense_similarity": round(float(retrieval["dense_similarity"]), 2),
            "categories": [c["category"] for c in (retrieval.get("candidates") or [])],
            "hyde_degraded": hyde_degraded,
        }
        if hyde_degraded and not external:
            state.hyde_degraded_count += 1
    sse("rag_context", {"batch_id": batch["id"], **batch["rag"]})

    search_result = None
    if force_manual_search or state.search_config["mode"] == "auto":
        reputation_providers = get_reputation_providers(
            state.search_config["abuseipdb_api_key"], state.search_config["virustotal_api_key"]
        )
        if force_manual_search:
            search_result = enrich_manual(evidence_text, reputation_providers)
        else:
            search_result = enrich_automatic(evidence_text, reputation_providers, platform=platform)

    with state.lock:
        batch["search"] = search_result
    sse("search_context", {"batch_id": batch["id"], "search": search_result})

    prompt = build_prompt_template(attack_enabled, platform=platform).format(
        rag_context=format_rag_block(retrieval),
        apk_context=apk_context,
        process_tree=process_tree,
        search_context=format_search_block(search_result),
        log_content=analysis_text,
        incident_context="" if external else incident_context_text(),
    )

    def on_token(token):
        with state.lock:
            chan.analysis_tokens += 1
            batch["tokens"] = chan.analysis_tokens
        sse("analysis_token", {
            "batch_id": batch["id"],
            "token": token,
            "token_count": chan.analysis_tokens,
            "elapsed": round(time.time() - chan.analysis_start_time, 1)
        })

    def verify_response(text):
        verified_sources = factual_sources
        if search_result and search_result.get("performed"):
            verified_sources = factual_sources + "\n" + format_search_block(search_result)
        return check_factual_consistency(verified_sources, text)

    def on_done(text, error):
        warnings = verify_response(text) if text else []
        classification = None
        if text:
            classification = classify_batch_response(
                text,
                ClassificationContext(
                    digest_stats=digest.stats,
                    rag=batch.get("rag"),
                    search=search_result,
                    external=external,
                ),
            ).to_dict()
        with state.lock:
            chan.analysis_busy = False
            duration = round(time.time() - chan.analysis_start_time, 1)
            if text:
                if warnings:
                    text = text + "\n\n⚠ Não confirmado no log bruto: " + ", ".join(warnings)
                if hyde_degraded:
                    text = text + ("\n\n⚠ HyDE indisponível nesta análise: retrieval usou o resumo agregado "
                                    "sem reescrita (o LLM de reescrita não respondeu).")
                batch["response"] = text
                batch["status"] = "complete"
                batch["factual_warnings"] = warnings
                batch["attack"] = map_attack(text, platform=platform) if attack_enabled else None
                batch["classification"] = classification
            else:
                batch["response"] = f"Error: {error}"
                batch["status"] = "error"
                batch["factual_warnings"] = []
                batch["attack"] = None
                batch["classification"] = None
            batch["duration"] = duration
            batch.pop(REPORT_CACHE_KEY, None)

        if not external and batch["status"] == BATCH_STATUS_COMPLETE:
            record_incident(batch["id"], text, classification)

        sse("analysis_done", {
            "batch_id": batch["id"],
            "status": batch["status"],
            "duration": duration,
            "tokens": batch["tokens"],
            "response": batch["response"],
            "factual_warnings": batch["factual_warnings"],
            "attack": batch["attack"],
            "classification": batch["classification"],
        })

    with state.lock:
        batch["llm_provider"] = state.llm_config.get("provider", "")
        batch["llm_model"] = state.llm_config.get("model", "")

    send_to_llm(prompt, on_token, on_done)


def run_chat(message):
    with state.lock:
        state.chat_busy = True
        state.chat_tokens = 0
        state.chat_start_time = time.time()

    broadcast_sse("chat_start", {})

    def on_token(token):
        with state.lock:
            state.chat_tokens += 1
        broadcast_sse("chat_token", {
            "token": token,
            "token_count": state.chat_tokens,
            "elapsed": round(time.time() - state.chat_start_time, 1)
        })

    def on_done(text, error):
        with state.lock:
            state.chat_busy = False
        broadcast_sse("chat_done", {
            "response": text if text else f"Error: {error}",
            "duration": round(time.time() - state.chat_start_time, 1),
            "tokens": state.chat_tokens
        })

    prompt_message = message
    with state.lock:
        active_platform = state.target_platform
    if active_platform == PLATFORM_ANDROID:
        apk_profile = android_controller.get_active_apk_dict()
        apk_block = format_apk_context_block(apk_profile)
        if apk_block:
            prompt_message = f"{apk_block}\nAnalyst question:\n{message}"

    send_to_llm(prompt_message, on_token, on_done)


class DashboardHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def send_json(self, data, status=200):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path_only, _, query = self.path.partition("?")
        report_route = _parse_report_route(path_only)
        if report_route is not None:
            raw_id, fmt, external = report_route
            self.dispatch_analysis_report(raw_id, fmt, external, query)
            return
        if self.path == "/":
            self.serve_dashboard()
        elif self.path == "/api/status":
            self.send_json(state.get_status())
        elif self.path == "/api/batches":
            with state.lock:
                batch_list = [{
                    "id": b["id"],
                    "timestamp": b["timestamp"],
                    "platform": b.get("platform", PLATFORM_LINUX),
                    "post_t0": bool(b.get("post_t0", False)),
                    "event_count": b["event_count"],
                    "status": b["status"],
                    "duration": b.get("duration", 0),
                    "tokens": b.get("tokens", 0),
                    "response": b.get("response", ""),
                    "classification": b.get("classification"),
                    "search_performed": bool((b.get("search") or {}).get("performed")),
                } for b in state.batches]
            self.send_json(batch_list)
        elif path_only.startswith("/api/batch/"):
            try:
                batch_id = int(path_only.split("/")[-1])
            except ValueError:
                self.send_json({"error": "Invalid batch ID"}, 400)
                return
            with state.lock:
                batch = next((b for b in state.batches if b["id"] == batch_id), None)
                payload = _public_batch_dict(batch) if batch else None
            if payload:
                self.send_json(payload)
            else:
                self.send_json({"error": "Batch not found"}, 404)
        elif self.path == "/api/external":
            with state.lock:
                items = [{
                    "id": b["id"],
                    "label": b["label"],
                    "timestamp": b["timestamp"],
                    "event_count": b["event_count"],
                    "analyzed_events": b["analyzed_events"],
                    "status": b["status"],
                    "duration": b.get("duration", 0),
                    "tokens": b.get("tokens", 0),
                    "response": b.get("response", ""),
                    "classification": b.get("classification"),
                    "search_performed": bool((b.get("search") or {}).get("performed")),
                } for b in state.external_batches]
            self.send_json(items)
        elif path_only.startswith("/api/external/"):
            try:
                batch_id = int(path_only.split("/")[-1])
            except ValueError:
                self.send_json({"error": "Invalid batch ID"}, 400)
                return
            with state.lock:
                batch = next((b for b in state.external_batches if b["id"] == batch_id), None)
                payload = _public_batch_dict(batch) if batch else None
            if payload:
                self.send_json(payload)
            else:
                self.send_json({"error": "Batch not found"}, 404)
        elif self.path == "/api/export/batches.zip":
            self.handle_export_zip()
        elif path_only == "/api/report/final/status":
            self.send_json(get_final_report_status())
        elif path_only == "/api/report/final.tex":
            self.handle_final_report_download(REPORT_FORMAT_TEX, inline=False)
        elif path_only == "/api/report/final.pdf":
            params = urllib.parse.parse_qs(query)
            inline = params.get("inline", [""])[0].lower() in ("1", "true")
            self.handle_final_report_download(REPORT_FORMAT_PDF, inline=inline)
        elif self.path == "/api/llm/config":
            with state.lock:
                cfg = dict(state.llm_config)
            cfg["api_key"] = "***" if cfg["api_key"] else ""
            self.send_json(cfg)
        elif self.path == "/api/llm/ollama-models":
            self.send_json({"models": fetch_ollama_models()})
        elif self.path == "/api/vm/metrics":
            with state.lock:
                self.send_json({
                    "timestamps": list(state.vm_metrics["timestamps"]),
                    "cpu": list(state.vm_metrics["cpu"]),
                    "mem_mb": list(state.vm_metrics["mem_mb"]),
                })
        elif self.path == "/api/vm/config":
            with state.lock:
                cfg = dict(state.vm_config)
                cfg["vm_running"] = state.vm_running
            cfg["disk_size_gb"] = get_disk_size_gb()
            self.send_json(cfg)
        elif self.path == "/api/vm/snapshots":
            self.handle_list_snapshots()
        elif path_only == "/api/platform":
            with state.lock:
                self.send_json({
                    "platform": state.target_platform,
                    "available": list(VALID_PLATFORMS),
                    "vm_running": state.vm_running,
                    "vm_busy": state.vm_busy,
                })
        elif path_only == "/api/android/avds":
            code, payload = android_controller.handle_list_avds()
            self.send_json(payload, code)
        elif path_only == "/api/android/capabilities":
            code, payload = android_controller.handle_check_capabilities()
            self.send_json(payload, code)
        elif path_only == "/api/android/config":
            code, payload = android_controller.handle_get_config()
            self.send_json(payload, code)
        elif path_only in ("/api/android/screen.png", "/api/android/screenshot.png"):
            force = path_only.endswith("screenshot.png")
            code, png_bytes, err = android_controller.handle_screen_png(force=force)
            if code != 200:
                self.send_json({"error": err}, code)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "image/png")
                self.send_header("Cache-Control", "no-store")
                if force:
                    self.send_header("Content-Disposition", 'attachment; filename="android_screenshot.png"')
                self.send_header("Content-Length", str(len(png_bytes)))
                self.end_headers()
                self.wfile.write(png_bytes)
        elif self.path == "/api/attack/config":
            with state.lock:
                cfg = dict(state.attack_config)
            self.send_json(cfg)
        elif self.path == "/api/search/config":
            with state.lock:
                cfg = dict(state.search_config)
            for key_field in ("abuseipdb_api_key", "virustotal_api_key"):
                cfg[key_field] = "***" if cfg[key_field] else ""
            self.send_json(cfg)
        elif self.path == "/api/stream":
            self.handle_sse()
        elif self.path.endswith(".png") or self.path.endswith(".svg"):
            self.serve_static_png()
        elif self.path.startswith("/novnc/"):
            self.serve_novnc_file()
        else:
            self.send_error(404)

    def _read_json_body(self):
        content_len = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_len)
        return json.loads(body)

    def _read_optional_json_body(self):
        content_len = int(self.headers.get("Content-Length", 0))
        if content_len == 0:
            return {}
        return json.loads(self.rfile.read(content_len))

    def handle_list_snapshots(self):
        with state.lock:
            platform = state.target_platform
            running = state.vm_running
        if platform == PLATFORM_ANDROID:
            code, payload = android_controller.handle_list_snapshots()
            payload["vm_running"] = running
            payload["platform"] = PLATFORM_ANDROID
            self.send_json(payload, code)
            return
        snapshots, error = list_snapshots()
        if snapshots is None:
            self.send_json({"error": error}, 500)
            return
        self.send_json({"disk": VM_QCOW2_PATH, "snapshots": snapshots, "vm_running": running})

    def snapshot_guard(self, tag, must_exist):
        with state.lock:
            blocked = state.vm_running or state.vm_busy
        if blocked:
            self.send_json({"error": "VM is running or busy"}, 409)
            return False
        exists, error = snapshot_exists(tag)
        if exists is None:
            self.send_json({"error": error}, 500)
            return False
        if must_exist and not exists:
            self.send_json({"error": "snapshot not found"}, 404)
            return False
        if not must_exist and exists:
            self.send_json({"error": "snapshot already exists"}, 409)
            return False
        return True

    def run_snapshot_action(self, flag, tag, status):
        ok, output = run_qemu_img_snapshot([flag, tag])
        if not ok:
            self.send_json({"error": output}, 500)
            return
        self.send_json({"status": status, "tag": tag})

    def handle_create_snapshot(self):
        tag = self.read_snapshot_tag()
        if tag is None:
            return
        with state.lock:
            platform = state.target_platform
        if platform == PLATFORM_ANDROID:
            code, payload = android_controller.handle_create_snapshot(tag)
            self.send_json(payload, code)
            return
        if self.snapshot_guard(tag, must_exist=False):
            self.run_snapshot_action("-c", tag, "created")

    def handle_restore_snapshot(self):
        tag = self.read_snapshot_tag()
        if tag is None:
            return
        with state.lock:
            platform = state.target_platform
        if platform == PLATFORM_ANDROID:
            code, payload = android_controller.handle_restore_snapshot(tag)
            self.send_json(payload, code)
            return
        if self.snapshot_guard(tag, must_exist=True):
            self.run_snapshot_action("-a", tag, "restored")

    def read_snapshot_tag(self):
        try:
            tag = str(self._read_json_body().get("tag", ""))
        except Exception:
            tag = ""
        if not SNAPSHOT_TAG_PATTERN.match(tag):
            self.send_json({"error": "invalid tag"}, 400)
            return None
        return tag

    def handle_pause_resume(self, pause):
        with state.lock:
            running, paused, platform = state.vm_running, state.vm_paused, state.target_platform
        if pause and (not running or paused):
            self.send_json({"error": "VM not running or already paused"}, 409)
            return
        if not pause and not paused:
            self.send_json({"error": "VM is not paused"}, 409)
            return
        if platform == PLATFORM_ANDROID:
            ok, error = android_controller.pause_sandbox() if pause else android_controller.resume_sandbox()
        else:
            ok, error = qmp_command("stop" if pause else "cont")
        if not ok:
            self.send_json({"error": error}, 500)
            return
        with state.lock:
            state.vm_paused = pause
        broadcast_sse("vm_state", {"paused": pause})
        self.send_json({"status": "paused" if pause else "resumed", "paused": pause})

    def do_DELETE(self):
        if self.path.startswith("/api/vm/snapshots/"):
            tag = urllib.parse.unquote(self.path[len("/api/vm/snapshots/"):])
            if not SNAPSHOT_TAG_PATTERN.match(tag):
                self.send_json({"error": "invalid tag"}, 400)
                return
            with state.lock:
                platform = state.target_platform
            if platform == PLATFORM_ANDROID:
                code, payload = android_controller.handle_delete_snapshot(tag)
                self.send_json(payload, code)
            elif self.snapshot_guard(tag, must_exist=True):
                self.run_snapshot_action("-d", tag, "deleted")
        elif self.path == "/api/baseline":
            clear_baseline()
            print("[pipeline_web] Baseline cleared", flush=True)
            self.send_json({"status": "ok", "active": False, "batch_ids": [], "signatures": 0})
        elif self.path == "/api/incident":
            clear_incident()
            print("[pipeline_web] Incident memory cleared", flush=True)
            self.send_json({"status": "ok", "active": False, "records": []})
        else:
            self.send_error(404)

    def do_POST(self):
        if self.path == "/api/chat":
            try:
                data = self._read_json_body()
                message = data.get("message", "").strip()
            except Exception:
                self.send_json({"error": "Invalid JSON"}, 400)
                return
            if not message:
                self.send_json({"error": "Empty message"}, 400)
                return
            if state.chat_busy:
                self.send_json({"error": "Chat is busy"}, 429)
                return
            chat_thread = threading.Thread(target=run_chat, args=(message,), daemon=True)
            chat_thread.start()
            self.send_json({"status": "started"})
        elif self.path == "/api/llm/config":
            try:
                data = self._read_json_body()
            except Exception:
                self.send_json({"error": "Invalid JSON"}, 400)
                return
            provider = data.get("provider", "").strip()
            model = data.get("model", "").strip()
            api_key = data.get("api_key", "").strip()
            effort = data.get("effort")
            if effort is not None:
                effort = str(effort).strip().lower()
                if effort not in CLAUDE_EFFORT_LEVELS:
                    self.send_json({"error": "Invalid effort"}, 400)
                    return
            if provider not in LLM_PROVIDERS:
                self.send_json({"error": "Invalid provider"}, 400)
                return
            if not model:
                self.send_json({"error": "Model is required"}, 400)
                return
            with state.lock:
                state.llm_config["provider"] = provider
                state.llm_config["model"] = model
                if api_key and api_key != "***":
                    state.llm_config["api_key"] = api_key
                if effort is not None:
                    state.llm_config["effort"] = effort
                current_effort = state.llm_config["effort"]
            print(f"[pipeline_web] LLM config updated: provider={provider} model={model} "
                  f"effort={current_effort or 'default'}", flush=True)
            broadcast_sse("llm_config", {"provider": provider, "model": model, "effort": current_effort})
            self.send_json({"status": "ok", "provider": provider, "model": model, "effort": current_effort})
        elif self.path == "/api/platform":
            try:
                data = self._read_json_body()
            except Exception:
                self.send_json({"error": "Invalid JSON"}, 400)
                return
            platform = str(data.get("platform") or "").strip().lower()
            clear_batches = bool(data.get("clear_batches", False))
            if platform not in VALID_PLATFORMS:
                self.send_json({"error": "platform must be 'linux' or 'android'"}, 400)
                return
            with state.lock:
                if state.vm_running or state.vm_busy:
                    self.send_json({"error": "Stop the running sandbox before switching platform"}, 409)
                    return
                changed = state.target_platform != platform
                state.target_platform = platform
                if changed:
                    state.detonation_t0 = None
                    state.baseline = {"profile": None, "batch_ids": []}
                    clear_run_memory_locked()
                    if clear_batches:
                        state.batches = []
                        state.batch_counter = 0
                        state.current_batch = []
                        state.events = []
                        state.events_per_port = {}
                        state.total_events = 0
                        state.ebpf_count = 0
                        state.network_count = 0
            broadcast_sse("platform_changed", {"platform": platform, "cleared": clear_batches})
            self.send_json({"status": "ok", "platform": platform})
        elif self.path == "/api/android/config":
            try:
                data = self._read_json_body()
            except Exception:
                self.send_json({"error": "Invalid JSON"}, 400)
                return
            code, payload = android_controller.handle_update_config(data)
            self.send_json(payload, code)
        elif self.path == "/api/android/apk/inspect":
            filename = (self.headers.get("X-Filename") or "").strip()
            length = int(self.headers.get("Content-Length") or 0)
            content = self.rfile.read(length) if length > 0 else b""
            code, payload = android_controller.handle_inspect_apk_upload(filename, content)
            if code == 200:
                broadcast_sse("android_apk", payload["apk"])
            self.send_json(payload, code)
        elif self.path == "/api/android/apk/detonate":
            try:
                data = self._read_optional_json_body()
            except Exception:
                self.send_json({"error": "Invalid JSON"}, 400)
                return
            code, payload = android_controller.handle_detonate_apk(data)
            if code == 200:
                t0_ts = payload["detonation"]["t0_timestamp"]
                with state.lock:
                    state.detonation_t0 = t0_ts
                broadcast_sse("detonation_t0", {"t0": t0_ts, "detonation": payload["detonation"]})
            self.send_json(payload, code)
        elif self.path == "/api/android/input":
            try:
                data = self._read_json_body()
            except Exception:
                self.send_json({"error": "Invalid JSON"}, 400)
                return
            code, payload = android_controller.handle_input(data)
            self.send_json(payload, code)
        elif self.path == "/api/detonation/mark-t0":
            t0_ts = time.time()
            with state.lock:
                state.detonation_t0 = t0_ts
            broadcast_sse("detonation_t0", {"t0": t0_ts})
            self.send_json({"status": "ok", "detonation_t0": t0_ts})
        elif self.path == "/api/vm/start":
            with state.lock:
                busy, running = state.vm_busy, state.vm_running
            if busy or running:
                self.send_json({"error": "VM already running or busy"}, 409)
            else:
                threading.Thread(target=vm_start_worker, daemon=True).start()
                self.send_json({"status": "starting"})
        elif self.path == "/api/vm/stop":
            with state.lock:
                busy, running = state.vm_busy, state.vm_running
            if busy or not running:
                self.send_json({"error": "VM not running or busy"}, 409)
            else:
                threading.Thread(target=vm_stop_worker, daemon=True).start()
                self.send_json({"status": "stopping"})
        elif self.path == "/api/vm/snapshots":
            self.handle_create_snapshot()
        elif self.path == "/api/vm/snapshots/restore":
            self.handle_restore_snapshot()
        elif self.path == "/api/vm/pause":
            self.handle_pause_resume(True)
        elif self.path == "/api/vm/resume":
            self.handle_pause_resume(False)
        elif self.path == "/api/vm/config":
            try:
                data = self._read_json_body()
                ram_mb = int(data.get("ram_mb"))
                cpus = int(data.get("cpus"))
            except Exception:
                self.send_json({"error": "ram_mb and cpus must be integers"}, 400)
                return
            if not (512 <= ram_mb <= 32768):
                self.send_json({"error": "ram_mb out of range (512-32768)"}, 400)
                return
            if not (1 <= cpus <= 16):
                self.send_json({"error": "cpus out of range (1-16)"}, 400)
                return
            with state.lock:
                detonation = bool(data.get("detonation", state.vm_config["detonation"]))
                restore_snapshot = str(data.get("restore_snapshot", state.vm_config["restore_snapshot"]))
                module_lockdown = data.get("module_lockdown", state.vm_config["module_lockdown"])
            if not isinstance(module_lockdown, bool):
                self.send_json({"error": "module_lockdown must be a boolean"}, 400)
                return
            if restore_snapshot:
                exists, error = snapshot_exists(restore_snapshot)
                if exists is None:
                    self.send_json({"error": error}, 500)
                    return
                if not exists:
                    self.send_json({"error": "restore_snapshot not found"}, 400)
                    return
            with state.lock:
                state.vm_config["ram_mb"] = ram_mb
                state.vm_config["cpus"] = cpus
                state.vm_config["detonation"] = detonation
                state.vm_config["restore_snapshot"] = restore_snapshot
                state.vm_config["module_lockdown"] = module_lockdown
            self.send_json({"status": "ok", "ram_mb": ram_mb, "cpus": cpus,
                            "detonation": detonation, "restore_snapshot": restore_snapshot,
                            "module_lockdown": module_lockdown})
        elif self.path == "/api/vm/disk-grow":
            try:
                add_gb = int(self._read_json_body().get("add_gb"))
            except Exception:
                self.send_json({"error": "add_gb must be an integer"}, 400)
                return
            if not (1 <= add_gb <= 500):
                self.send_json({"error": "add_gb out of range (1-500)"}, 400)
                return
            with state.lock:
                running = state.vm_running
            if running:
                self.send_json({"error": "Stop the VM before resizing its disk"}, 409)
                return
            try:
                result = subprocess.run(
                    ["qemu-img", "resize", VM_QCOW2_PATH, f"+{add_gb}G"],
                    capture_output=True, text=True, timeout=30,
                )
            except Exception as e:
                self.send_json({"error": str(e)}, 500)
                return
            if result.returncode != 0:
                self.send_json({"error": (result.stdout + result.stderr).strip()}, 500)
                return
            self.send_json({
                "status": "ok",
                "disk_size_gb": get_disk_size_gb(),
                "note": "Grow the guest partition/filesystem from inside the VM to use the new space",
            })
        elif self.path == "/api/vm/send-file":
            script_dir = os.path.dirname(os.path.abspath(__file__))
            shared_dir = os.path.join(script_dir, VM_SHARED_DIRNAME)
            os.makedirs(shared_dir, exist_ok=True)
            filename = os.path.basename((self.headers.get("X-Filename") or "").strip())
            length = int(self.headers.get("Content-Length") or 0)
            content = self.rfile.read(length)
            if not filename or not content:
                self.send_json({"error": "Missing file"}, 400)
                return
            try:
                with open(os.path.join(shared_dir, filename), "wb") as f:
                    f.write(content)
            except Exception as e:
                self.send_json({"error": str(e)}, 500)
                return
            self.send_json({
                "status": "ok",
                "filename": filename,
                "auto_mounted": os.path.exists(os.path.join(script_dir, GUEST_AUTOMOUNT_MARKER)),
                "mount_hint": "sudo mkdir -p /mnt/shared && sudo mount -t 9p -o trans=virtio,version=9p2000.L cerise_share /mnt/shared",
            })
        elif self.path == "/api/attack/config":
            try:
                data = self._read_json_body()
            except Exception:
                self.send_json({"error": "Invalid JSON"}, 400)
                return
            enabled = data.get("enabled")
            if not isinstance(enabled, bool):
                self.send_json({"error": "Invalid value for enabled"}, 400)
                return
            with state.lock:
                state.attack_config["enabled"] = enabled
            if DEMO_MODE:
                apply_demo_attack_variant(enabled)
            print(f"[pipeline_web] ATT&CK mapping config updated: enabled={enabled}", flush=True)
            broadcast_sse("attack_config", {"enabled": enabled, "refresh": DEMO_MODE})
            self.send_json({"status": "ok", "enabled": enabled})
        elif self.path == "/api/report/final/generate":
            try:
                body = self._read_optional_json_body()
                include_llm, batch_ids = parse_final_report_request(body)
                result_status = start_final_report_generation(include_llm=include_llm, batch_ids=batch_ids)
            except FinalReportError as error:
                code = 409 if "No completed batches" in str(error) else 400
                self.send_json({"error": str(error)}, code)
                return
            except ValueError:
                self.send_json({"error": "Invalid JSON"}, 400)
                return
            http_status = 200 if result_status == FINAL_REPORT_STATUS_READY else 202
            self.send_json(get_final_report_status(), http_status)
        elif self.path == "/api/baseline/capture":
            try:
                batch_ids = parse_baseline_batch_ids(self._read_optional_json_body())
                selected, signatures = capture_baseline(batch_ids)
            except BaselineError as error:
                self.send_json({"error": str(error)}, 400)
                return
            except ValueError:
                self.send_json({"error": "Invalid JSON"}, 400)
                return
            print(f"[pipeline_web] Baseline captured from batches {selected}: {signatures} signatures", flush=True)
            self.send_json({"status": "ok", "active": True, "batch_ids": selected, "signatures": signatures})
        elif self.path == "/api/search/config":
            try:
                data = self._read_json_body()
            except Exception:
                self.send_json({"error": "Invalid JSON"}, 400)
                return
            mode = data.get("mode", "").strip()
            abuseipdb_api_key = data.get("abuseipdb_api_key", "").strip()
            virustotal_api_key = data.get("virustotal_api_key", "").strip()
            if mode not in ("disabled", "auto", "manual"):
                self.send_json({"error": "Invalid mode"}, 400)
                return
            with state.lock:
                state.search_config["mode"] = mode
                if abuseipdb_api_key and abuseipdb_api_key != "***":
                    state.search_config["abuseipdb_api_key"] = abuseipdb_api_key
                if virustotal_api_key and virustotal_api_key != "***":
                    state.search_config["virustotal_api_key"] = virustotal_api_key
            print(f"[pipeline_web] Search config updated: mode={mode}", flush=True)
            broadcast_sse("search_config", {"mode": mode})
            self.send_json({"status": "ok", "mode": mode})
        elif self.path == "/api/external":
            try:
                data = self._read_json_body()
                text = str(data.get("logs", ""))
                label = str(data.get("label", "")).strip()[:80]
            except Exception:
                self.send_json({"error": "Invalid JSON"}, 400)
                return
            if not text.strip():
                self.send_json({"error": "No log content provided"}, 400)
                return
            if len(text) > EXTERNAL_MAX_CHARS:
                self.send_json({"error": f"Input too large (max {EXTERNAL_MAX_CHARS} characters)"}, 413)
                return
            if len([ln for ln in text.splitlines() if ln.strip()]) > EXTERNAL_MAX_LINES:
                self.send_json({"error": f"Too many lines (max {EXTERNAL_MAX_LINES})"}, 413)
                return
            batch = create_external_batch(label, text)
            self.send_json({"status": "queued", "id": batch["id"]})
        elif self.path.startswith("/api/external/") and self.path.endswith("/search"):
            try:
                batch_id = int(self.path.split("/")[-2])
            except (ValueError, IndexError):
                self.send_json({"error": "Invalid batch ID"}, 400)
                return
            if state.search_config["mode"] != "manual":
                self.send_json({"error": "Search mode is not set to Manual"}, 400)
                return
            with state.lock:
                batch = next((b for b in state.external_batches if b["id"] == batch_id), None)
                if batch and batch["status"] in ("complete", "error"):
                    batch["status"] = "queued"
                    batch.pop(REPORT_CACHE_KEY, None)
                    requeued = True
                else:
                    requeued = False
            if not batch:
                self.send_json({"error": "Batch not found"}, 404)
                return
            if not requeued:
                self.send_json({"error": "Batch is still being analyzed"}, 409)
                return
            broadcast_sse("ext_batch_requeued", {"id": batch["id"], "status": "queued"})
            external_queue.put((batch, True))
            self.send_json({"status": "queued"})
        elif self.path.startswith("/api/batch/") and self.path.endswith("/search"):
            try:
                batch_id = int(self.path.split("/")[-2])
            except (ValueError, IndexError):
                self.send_json({"error": "Invalid batch ID"}, 400)
                return
            if state.search_config["mode"] != "manual":
                self.send_json({"error": "Search mode is not set to Manual"}, 400)
                return
            with state.lock:
                batch = next((b for b in state.batches if b["id"] == batch_id), None)
                if batch and batch["status"] in ("complete", "error"):
                    batch["status"] = "queued"
                    batch.pop(REPORT_CACHE_KEY, None)
                    requeued = True
                else:
                    requeued = False
            if not batch:
                self.send_json({"error": "Batch not found"}, 404)
                return
            if not requeued:
                self.send_json({"error": "Batch is still being analyzed"}, 409)
                return
            broadcast_sse("batch_requeued", {"id": batch["id"], "status": "queued"})
            analysis_queue.put((batch, True))
            self.send_json({"status": "queued"})
        else:
            self.send_error(404)

    def dispatch_analysis_report(self, raw_id, fmt, external, query):
        try:
            batch_id = int(raw_id)
        except ValueError:
            self.send_json({"error": "Invalid batch id"}, 400)
            return
        params = urllib.parse.parse_qs(query)
        inline = params.get("inline", [""])[0].lower() in ("1", "true")
        self.handle_analysis_report(batch_id, fmt, external, inline)

    def _snapshot_report_inputs(self, batch_id, fmt, external):
        with state.lock:
            batch = _find_batch_locked(batch_id, external)
            if batch is None:
                return None, None, None, None
            status = batch.get("status")
            if status != BATCH_STATUS_COMPLETE:
                return status, None, None, None
            cached = (batch.get(REPORT_CACHE_KEY) or {}).get(fmt)
            if cached is not None:
                return status, cached, None, None
            snapshot = _public_batch_dict(batch)
            llm_info = _public_llm_info_locked()
            return status, None, snapshot, llm_info

    def _build_and_cache_report(self, batch_id, fmt, external, snapshot, llm_info):
        expected_response = snapshot.get("response")
        if fmt == REPORT_FORMAT_TEX:
            tex_src = build_analysis_tex(snapshot, external=external, llm_info=llm_info)
            _store_report_cache(batch_id, external, expected_response, {REPORT_FORMAT_TEX: tex_src})
            return tex_src
        with report_build_semaphore:
            cached_pdf = _get_cached_report(batch_id, external, expected_response, REPORT_FORMAT_PDF)
            if cached_pdf is not None:
                return cached_pdf
            tex_src, pdf_bytes = build_analysis_report(
                snapshot,
                external=external,
                llm_info=llm_info,
                timeout_seconds=REPORT_BUILD_TIMEOUT_SECONDS,
            )
        _store_report_cache(
            batch_id,
            external,
            expected_response,
            {REPORT_FORMAT_TEX: tex_src, REPORT_FORMAT_PDF: pdf_bytes},
        )
        return pdf_bytes

    def _send_named_report_bytes(self, body, fmt, filename, inline):
        disposition = "inline" if inline and fmt == REPORT_FORMAT_PDF else "attachment"
        self.send_response(200)
        self.send_header("Content-Type", REPORT_CONTENT_TYPES[fmt])
        self.send_header("Content-Disposition", f'{disposition}; filename="{filename}"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

    def _send_report_bytes(self, body, fmt, batch_id, external, inline):
        scope = "external" if external else "batch"
        filename = f"maltrace_{scope}_report_{batch_id:04d}.{fmt}"
        self._send_named_report_bytes(body, fmt, filename, inline)

    def handle_final_report_download(self, fmt, inline):
        with state.lock:
            fr = state.final_report
            status = fr["status"]
            fingerprint = fr["fingerprint"]
            tex_source = fr["tex"]
            cached_pdf = fr["pdf"]
        if status != FINAL_REPORT_STATUS_READY or not tex_source:
            self.send_json({"error": "Session report is not ready; generate it first"}, 409)
            return
        filename = f"{FINAL_REPORT_FILENAME_PREFIX}.{fmt}"
        if fmt == REPORT_FORMAT_TEX:
            self._send_named_report_bytes(tex_source.encode("utf-8"), fmt, filename, inline=False)
            return
        if cached_pdf is not None:
            self._send_named_report_bytes(cached_pdf, fmt, filename, inline=inline)
            return
        try:
            with report_build_semaphore:
                with state.lock:
                    if state.final_report["fingerprint"] == fingerprint and state.final_report["pdf"] is not None:
                        pdf_bytes = state.final_report["pdf"]
                    else:
                        pdf_bytes = None
                if pdf_bytes is None:
                    pdf_bytes = compile_latex_to_pdf(
                        tex_source,
                        timeout_seconds=REPORT_BUILD_TIMEOUT_SECONDS,
                    )
                    with state.lock:
                        if state.final_report["fingerprint"] == fingerprint:
                            state.final_report["pdf"] = pdf_bytes
        except ReportBuildError as err:
            details = (err.log_excerpt or "")[:REPORT_ERROR_DETAILS_MAX_CHARS]
            self.send_json({"error": err.message, "details": details}, 503)
            return
        except Exception as err:
            self.send_json({"error": str(err)}, 500)
            return
        self._send_named_report_bytes(pdf_bytes, fmt, filename, inline=inline)

    def handle_analysis_report(self, batch_id, fmt, external, inline):
        status, cached, snapshot, llm_info = self._snapshot_report_inputs(batch_id, fmt, external)
        if status is None:
            self.send_json({"error": "Batch not found"}, 404)
            return
        if status != BATCH_STATUS_COMPLETE:
            self.send_json({"error": "Analysis is not complete yet"}, 409)
            return
        if cached is not None:
            body = cached if isinstance(cached, bytes) else cached.encode("utf-8")
            self._send_report_bytes(body, fmt, batch_id, external, inline)
            return
        try:
            payload = self._build_and_cache_report(batch_id, fmt, external, snapshot, llm_info)
        except ReportBuildError as err:
            details = (err.log_excerpt or "")[:REPORT_ERROR_DETAILS_MAX_CHARS]
            self.send_json({"error": err.message, "details": details}, 503)
            return
        except Exception as err:
            self.send_json({"error": str(err)}, 500)
            return
        body = payload if isinstance(payload, bytes) else payload.encode("utf-8")
        self._send_report_bytes(body, fmt, batch_id, external, inline)

    def handle_export_zip(self):
        with state.lock:
            batches_snapshot = [_public_batch_dict(b) for b in state.batches]

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            for b in batches_snapshot:
                filename = f"batch_{b['id']:04d}.json"
                zf.writestr(filename, json.dumps(b, indent=2, ensure_ascii=False))
            manifest = {
                "exported_at": time.time(),
                "batch_count": len(batches_snapshot),
                "total_events": sum(b.get("event_count", 0) for b in batches_snapshot),
            }
            zf.writestr("manifest.json", json.dumps(manifest, indent=2))

        body = buf.getvalue()
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Disposition", "attachment; filename=\"batches_export.zip\"")
        self.send_header("Content-Length", len(body))
        self.end_headers()
        self.wfile.write(body)

    def serve_dashboard(self):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        html_path = os.path.join(script_dir, "dashboard.html")
        try:
            with open(html_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", len(content))
            self.end_headers()
            self.wfile.write(content)
        except FileNotFoundError:
            self.send_error(500, "dashboard.html not found")

    def serve_static_png(self):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        filename = os.path.basename(self.path)
        file_path = os.path.abspath(os.path.join(script_dir, filename))
        if not file_path.startswith(script_dir) or not os.path.exists(file_path):
            self.send_error(404)
            return
        content_type = "image/svg+xml" if filename.endswith(".svg") else "image/png"
        try:
            with open(file_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", len(content))
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self.send_error(500, str(e))

    def serve_novnc_file(self):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        novnc_root = os.path.abspath(os.path.join(script_dir, NOVNC_DIR))
        rel_path = self.path[len("/novnc/"):].split("?")[0]
        file_path = os.path.abspath(os.path.join(novnc_root, rel_path))
        if not file_path.startswith(novnc_root + os.sep) or not os.path.isfile(file_path):
            self.send_error(404)
            return
        content_type = mimetypes.guess_type(file_path)[0] or "application/octet-stream"
        try:
            with open(file_path, "rb") as f:
                content = f.read()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", len(content))
            self.end_headers()
            self.wfile.write(content)
        except Exception as e:
            self.send_error(500, str(e))

    def handle_sse(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()

        client_id = id(threading.current_thread())
        with state.lock:
            state.sse_clients[client_id] = self.wfile

        try:
            while True:
                time.sleep(15)
                self.wfile.write(b": keepalive\n\n")
                self.wfile.flush()
        except Exception:
            pass
        finally:
            with state.lock:
                state.sse_clients.pop(client_id, None)


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


DEMO_LLM_PROVIDER = "claude"
DEMO_LLM_MODEL = "claude-haiku-5-5"
DEMO_VARIANTS = {"main": {}, "external": {}}
DEMO_ATTACK_IDS_MAIN = [
    "NONE",
    "T1003.008",
    "T1068",
    "T1620",
    "T1571, T1071",
    "T1611",
    "T1070.002, T1070.003",
    "T1685",
    "T1685, T1685.003",
    "T1222.002, T1016.001",
]
DEMO_ATTACK_IDS_EXTERNAL = [
    "T1059.012, T1489, T1486",
    "NONE",
]


def _build_demo_variants(response, attack_ids, tokens):
    if re.search(r"CONFIDENCE:\s*(?:LOW|MEDIUM|HIGH)\n", response):
        with_attack = re.sub(
            r"(CONFIDENCE:\s*(?:LOW|MEDIUM|HIGH)\n)",
            lambda m: m.group(1) + f"ATTACK: {attack_ids}\n",
            response,
            count=1,
        )
    else:
        with_attack = re.sub(
            r"(SEVERITY: \d\n)",
            lambda m: m.group(1) + f"ATTACK: {attack_ids}\n",
            response,
            count=1,
        )
    return {
        "off": {"response": response, "attack": None, "tokens": tokens},
        "on": {"response": with_attack, "attack": map_attack(with_attack), "tokens": tokens + 10},
    }


def apply_demo_attack_variant(enabled):
    key = "on" if enabled else "off"
    with state.lock:
        for scope, items in (("main", state.batches), ("external", state.external_batches)):
            for b in items:
                variants = DEMO_VARIANTS[scope].get(b["id"])
                if variants:
                    b.update(variants[key])
                    b.pop(REPORT_CACHE_KEY, None)


def seed_demo_batches():
    now = time.time()
    ts = [now - (9 - i) * 40 for i in range(10)]

    sensor_ports = {
        "dangerous_syscalls": "ch1",
        "docker_socket_acess": "ch2",
        "fileless_execution": "ch3",
        "kernel_module_load": "ch4",
        "log_tampering": "ch5",
        "network_suspicious": "ch6",
        "privilege_escalation": "ch7",
        "sensitive_file_acess": "ch8",
        "suspicious_exec": "ch9",
        "persistence_activity": "ch11",
    }
    sensor_base_sequence = {name: 120 + 37 * index for index, name in enumerate(sensor_ports)}
    heartbeat_interval_per_batch = 8

    def heartbeat_line(sensor, batch_number, alive=1):
        sequence = sensor_base_sequence[sensor] + heartbeat_interval_per_batch * (batch_number - 1)
        return f'[ebpf:{sensor_ports[sensor]}] {{"e":"hb","s":"{sensor}","q":{sequence},"a":{alive}}}'

    healthy_heartbeat_sensors = [
        ["dangerous_syscalls", "log_tampering", "suspicious_exec"],
        ["sensitive_file_acess", "privilege_escalation"],
        ["dangerous_syscalls", "persistence_activity", "network_suspicious"],
        ["fileless_execution", "log_tampering", "kernel_module_load"],
        ["network_suspicious", "sensitive_file_acess", "docker_socket_acess"],
        ["docker_socket_acess", "persistence_activity", "suspicious_exec"],
        ["log_tampering", "sensitive_file_acess", "persistence_activity", "dangerous_syscalls"],
    ]
    live_sensors_after_tamper = [
        "dangerous_syscalls", "docker_socket_acess", "fileless_execution", "kernel_module_load",
        "network_suspicious", "privilege_escalation", "suspicious_exec",
    ]
    killed_sensors = ["log_tampering", "sensitive_file_acess", "persistence_activity"]

    net_pkg_1 = (
        '{"packet_number": 201, "timestamp": "2026-09-17T14:18:11.442019+00:00", '
        '"ethernet": {"src_mac": "52:54:00:12:34:56", "dst_mac": "52:55:0a:00:02:02", "type": "0x800"}, '
        '"network": {"version": 4, "src_ip": "10.0.2.15", "dst_ip": "91.189.91.39", "protocol_number": 6, '
        '"protocol_name": "TCP", "ttl": 64, "tos": 0, "identification": 9931, "flags": "DF", '
        '"fragment_offset": 0, "total_length": 60, "header_length": 20}, '
        '"transport": {"protocol": "TCP", "src_port": 47201, "dst_port": 443, "flags": "SYN", "seq": 0, "ack": 0}, '
        '"payload": {"size_bytes": 0, "hex_preview": ""}, '
        '"process": {"pid": 900, "name": "unattended-upgr", "user": "root"}, '
        '"direction": "outbound", "raw_packet_size": 60}'
    )
    net_pkg_beacon = (
        '{"packet_number": 812, "timestamp": "2026-09-17T14:22:41.203981+00:00", '
        '"ethernet": {"src_mac": "52:54:00:12:34:56", "dst_mac": "52:55:0a:00:02:02", "type": "0x800"}, '
        '"network": {"version": 4, "src_ip": "10.0.2.15", "dst_ip": "185.220.101.47", "protocol_number": 6, '
        '"protocol_name": "TCP", "ttl": 64, "tos": 0, "identification": 44821, "flags": "DF", '
        '"fragment_offset": 0, "total_length": 68, "header_length": 20}, '
        '"transport": {"protocol": "TCP", "src_port": 51422, "dst_port": 4444, "flags": "PSH,ACK", "seq": 1, "ack": 1}, '
        '"payload": {"size_bytes": 16, "hex_preview": "4245414e0001000000000000000000"}, '
        '"process": {"pid": 4903, "name": "upd8r", "user": "root"}, '
        '"direction": "outbound", "raw_packet_size": 82}'
    )

    batches_raw = [
        {
            "events": [
                "[ebpf:ch1] 14:18:02  systemd          1        0        execve     /lib/systemd/systemd-udevd",
                "[ebpf:ch1] 14:18:04  cron             612      0        execve     /usr/sbin/cron",
                "[ebpf:ch8] COMM: logrotate        PID: 615      UID: 0       FLAGS: 0x0    FILE: /var/log/syslog",
                "[ebpf:ch9] COMM: run-parts        PID: 618      PPID: 612     UID: 0      PATH: /etc/cron.daily/apt-compat FLAGS:",
                f"[network:ch10] {net_pkg_1}",
            ],
            "response": (
                "VERDICT: SAFE\n"
                "SEVERITY: 1\n"
                "CONFIDENCE: HIGH\n"
                "ANALYSIS: All observed activity matches routine system maintenance. cron (PID 612) invoked "
                "logrotate and /etc/cron.daily/apt-compat at their scheduled window, both running as root with "
                "expected parent/child ancestry from systemd -> cron -> run-parts. The only network event is an "
                "outbound TCP SYN from unattended-upgr (PID 900, root) to 91.189.91.39:443, which is consistent "
                "with the apt-compat job checking for package updates over HTTPS. The External Search Results "
                "for 91.189.91.39 support this reading: AbuseIPDB assesses it as clean, with no abuse reports "
                "and Canonical Group Limited as the ISP, and VirusTotal assesses it as negligible (likely false "
                "positive) under the same owner. Neither assessment is evidence of a threat, and the raw log "
                "shows no behavior that contradicts them. No sensitive-file, privilege-escalation, or network "
                "anomaly categories were triggered. No further action needed."
            ),
            "rag": {"category": "UNKNOWN", "confidence": "LOW", "score": 0.11, "dense_similarity": 0.14, "categories": [], "hyde_degraded": False},
            "tokens": 247, "duration": 5.4,
        },
        {
            "events": [
                "[ebpf:ch8] COMM: vim              PID: 3312     UID: 1000    FLAGS: 0x0    FILE: /etc/shadow",
                "[ebpf:ch9] COMM: vim              PID: 3312     PPID: 3290    UID: 1000    PATH: /usr/bin/vim.basic FLAGS:",
                "[ebpf:ch1] 14:19:47  bash             3290     1000     openat     /home/cerise/.bash_history",
            ],
            "response": (
                "VERDICT: SUSPICIOUS\n"
                "SEVERITY: 2\n"
                "CONFIDENCE: MEDIUM\n"
                "ANALYSIS: vim (PID 3312, uid 1000) opened /etc/shadow directly, which matches the Sensitive File "
                "Access category (Base Criticality Level 3 in the retrieved doc), but the retrieved category is "
                "MEDIUM confidence and the access pattern (interactive editor, single open, no subsequent write "
                "syscalls or exfiltration) is about as consistent with an administrator auditing local accounts as "
                "with recon. No correlated network or privilege-escalation activity followed within this window. "
                "Recommend monitoring PID 3312's parent shell for follow-up actions before escalating."
            ),
            "rag": {"category": "sensitive_file_access", "confidence": "MEDIUM", "score": 0.58, "dense_similarity": 0.61, "categories": ["sensitive_file_access"], "hyde_degraded": False},
            "tokens": 201, "duration": 4.6,
        },
        {
            "events": [
                "[ebpf:ch9] COMM: cnfg_updater     PID: 4821     PPID: 4790    UID: 1000    PATH: /tmp/.X11-unix/.cache/upd8r FLAGS: [SUSPICIOUS_PATH]",
                "[ebpf:ch7] 14:22:03  cnfg_updater     4821     1000     setresuid  ",
                "[ebpf:ch7] 14:22:03  cnfg_updater     4821     1000     setresuid  ruid=1000, euid=0, suid=0",
                "[ebpf:ch1] 14:22:03  cnfg_updater     4821     0        execve     /tmp/.X11-unix/.cache/upd8r",
            ],
            "response": (
                "VERDICT: THREAT\n"
                "SEVERITY: 4\n"
                "CONFIDENCE: HIGH\n"
                "ANALYSIS: Process cnfg_updater (PID 4821, spawned from an interactive bash at PPID 4790, uid 1000) "
                "called setresuid(ruid=1000, euid=0, suid=0), successfully transitioning from an unprivileged shell "
                "to root without going through sudo/pkexec or any setuid binary. This matches the Privilege "
                "Escalation category's core Anomaly Pattern (Base Criticality Level 4) and does not match its "
                "Normal Patterns, which require a known setuid binary in the call path. No corresponding sudo log "
                "entry exists for this uid/pid pair in the batch. Treat PID 4821 and its process tree as "
                "compromised going forward."
            ),
            "rag": {"category": "privilege_escalation", "confidence": "HIGH", "score": 0.84, "dense_similarity": 0.79, "categories": ["privilege_escalation"], "hyde_degraded": False},
            "tokens": 248, "duration": 5.9,
        },
        {
            "events": [
                '[ebpf:ch3] {"e":"fm","c":"upd8r","p":4903,"u":0,"n":"memfd:a3f21c (deleted)"}',
                "[ebpf:ch9] COMM: upd8r            PID: 4903     PPID: 4821    UID: 0       PATH: /proc/self/fd/7 FLAGS: [SUSPICIOUS_PATH] [UNEXPECTED_USER]",
                "[ebpf:ch1] 14:22:39  upd8r            4903     0        mmap       PROT_EXEC|PROT_WRITE",
            ],
            "response": (
                "VERDICT: THREAT\n"
                "SEVERITY: 5\n"
                "CONFIDENCE: HIGH\n"
                "ANALYSIS: Immediately after the privilege escalation in the prior window (same COMM cnfg_updater, "
                "now PID 4903, root), the process executed code from an anonymous memfd (memfd:a3f21c (deleted)) "
                "with no backing file on disk, a textbook fileless-execution technique used to evade file-based "
                "AV/EDR. This corroborates the Fileless Execution category's Anomaly Pattern (Base Criticality "
                "Level 5) at HIGH confidence; there is no benign Normal Pattern (e.g. JIT compiler, systemd-run) "
                "that matches an unlinked memfd running as root right after an unauthorized setresuid. Combined "
                "with the privilege escalation in the previous batch, this is a single causal chain: unprivileged "
                "shell -> root escalation -> fileless payload execution."
            ),
            "rag": {"category": "fileless_execution", "confidence": "HIGH", "score": 0.91, "dense_similarity": 0.88, "categories": ["fileless_execution", "privilege_escalation"], "hyde_degraded": False},
            "tokens": 289, "duration": 6.7,
        },
        {
            "events": [
                "[ebpf:ch6] COMM: upd8r      PID: 4903   UID: 0      IP: 3118853167     :4444 FLAGS: SUSPICIOUS",
                f"[network:ch10] {net_pkg_beacon}",
            ],
            "response": (
                "VERDICT: THREAT\n"
                "SEVERITY: 5\n"
                "CONFIDENCE: HIGH\n"
                "ANALYSIS: PID 4903 (the same fileless payload from the previous batch, now running as root) "
                "opened an outbound TCP connection from 10.0.2.15:51422 to 185.220.101.47:4444, and the "
                "kernel-level Network Suspicious probe independently flagged the same PID/UID pair on that "
                "destination. The 16-byte payload beginning with the ASCII marker \"BEACON\" is consistent with a "
                "C2 check-in rather than legitimate application traffic, and port 4444 is a common default for "
                "post-exploitation frameworks. Correlating the [ebpf] and [network] events by PID confirms this is "
                "the same process chain as the two prior THREAT batches, not an independent event. Recommend "
                "isolating the host and blocking 185.220.101.47 immediately."
            ),
            "rag": {"category": "network_suspicious", "confidence": "HIGH", "score": 0.87, "dense_similarity": 0.82, "categories": ["network_suspicious", "fileless_execution"], "hyde_degraded": False},
            "tokens": 275, "duration": 6.1,
        },
        {
            "events": [
                '[ebpf:ch2] {"evt":"docker_sock","comm":"curl","pid":5210,"ppid":5188,"uid":1000,"path":"/var/run/docker.sock"}',
                "[ebpf:ch9] COMM: curl             PID: 5210     PPID: 5188    UID: 1000    PATH: /usr/bin/curl FLAGS:",
            ],
            "response": (
                "VERDICT: SUSPICIOUS\n"
                "SEVERITY: 3\n"
                "CONFIDENCE: MEDIUM\n"
                "ANALYSIS: curl (PID 5210, uid 1000, PPID 5188) connected to /var/run/docker.sock, matching the "
                "Docker Socket Access category (Base Criticality Level 3, MEDIUM confidence retrieved). "
                "Unprivileged access to the Docker socket is a known container-escape / privilege-escalation "
                "vector (equivalent to root), but this single event alone doesn't confirm exploitation; no "
                "follow-up container-creation or volume-mount API call was captured in this window, and curl "
                "against the socket can also occur during legitimate local tooling or debugging. Recommend "
                "watching PID 5210's parent (5188) for a subsequent docker create/API call with a mounted host "
                "path before escalating to THREAT."
            ),
            "rag": {"category": "docker_socket_access", "confidence": "MEDIUM", "score": 0.55, "dense_similarity": 0.52, "categories": ["docker_socket_access"], "hyde_degraded": False},
            "tokens": 231, "duration": 5.2,
        },
        {
            "events": [
                '[ebpf:ch5] {"e":"log_tamp","c":"upd8r","p":4903,"u":0,"f":"/var/log/auth.log"}',
                '[ebpf:ch5] {"e":"log_tamp","c":"upd8r","p":4903,"u":0,"f":"/home/cerise/.bash_history"}',
                "[ebpf:ch9] COMM: upd8r            PID: 4903     PPID: 4821    UID: 0       PATH: /usr/bin/truncate FLAGS: [UNEXPECTED_USER]",
            ],
            "response": (
                "VERDICT: THREAT\n"
                "SEVERITY: 4\n"
                "CONFIDENCE: HIGH\n"
                "ANALYSIS: The same root-owned process (upd8r, PID 4903, descendant of the PID 4821 chain flagged "
                "as THREAT twice already in this session) truncated /var/log/auth.log and "
                "/home/cerise/.bash_history immediately after the C2 beacon in the prior batch. This matches the "
                "Log Tampering category's Anomaly Pattern at HIGH confidence (Base Criticality Level 4): "
                "legitimate log rotation is performed by logrotate under a cron-owned ancestry (see batch #1 for "
                "the benign baseline), never by a process that just escalated privileges and beaconed to an "
                "external IP. This is consistent anti-forensics behavior closing out a full intrusion chain: "
                "privilege escalation -> fileless execution -> C2 beacon -> log tampering."
            ),
            "rag": {"category": "log_tampering", "confidence": "HIGH", "score": 0.89, "dense_similarity": 0.85, "categories": ["log_tampering"], "hyde_degraded": False},
            "tokens": 267, "duration": 6.0,
        },
        {
            "events": [
                '[ebpf:ch1] {"e":"sensor_tamper","c":"upd8r","p":4903,"u":0,"s":9,"t":"bpftrace","tp":811}',
                '[ebpf:ch1] {"e":"sensor_tamper","c":"upd8r","p":4903,"u":0,"s":9,"t":"bpftrace","tp":818}',
                '[ebpf:ch1] {"e":"sensor_tamper","c":"upd8r","p":4903,"u":0,"s":9,"t":"bpftrace","tp":821}',
            ]
            + [heartbeat_line(name, 8, 0) for name in killed_sensors]
            + [heartbeat_line(name, 8) for name in live_sensors_after_tamper],
            "response": (
                "VERDICT: THREAT\n"
                "SEVERITY: 5\n"
                "CONFIDENCE: HIGH\n"
                "ANALYSIS: SENSOR HEALTH WARNING: the root-owned upd8r (PID 4903), the same process that "
                "truncated the logs in the prior batch, sent three SIGKILL signals (signal 9) to bpftrace "
                "processes (target PIDs 811, 818 and 821), and the log_tampering, sensitive_file_acess and "
                "persistence_activity sensors each emitted a final heartbeat with alive=0 right after. This is "
                "deliberate evasion following the log truncation in batch #7, not a crash: the kills come from "
                "the attacker's own process chain (privilege escalation -> fileless execution -> C2 beacon -> "
                "log tampering -> sensor termination). From this point on, coverage of sensitive files, logs and "
                "persistence is blind, so the absence of events from those sensors must not be read as absence "
                "of activity. Recommend isolating the VM immediately and treating every later event as "
                "incomplete."
            ),
            "rag": {"category": "log_tampering", "confidence": "MEDIUM", "score": 0.66, "dense_similarity": 0.63, "categories": ["log_tampering", "privilege_escalation"], "hyde_degraded": False},
            "tokens": 284, "duration": 6.5,
        },
        {
            "events": [
                '[ebpf:ch5] {"e":"auth_fail","why":"bad_mac","n":12}',
                '[ebpf:ch5] {"e":"auth_fail","why":"replay","n":3}',
            ]
            + [heartbeat_line(name, 9) for name in live_sensors_after_tamper],
            "response": (
                "VERDICT: THREAT\n"
                "SEVERITY: 5\n"
                "CONFIDENCE: MEDIUM\n"
                "ANALYSIS: TELEMETRY AUTHENTICATION WARNING: 15 frames were rejected on the channel of the "
                "log_tampering sensor, which was killed in the previous batch (12 bad_mac and 3 replay). A "
                "root attacker who already terminated the sensors is trying to inject forged telemetry or "
                "replay captured frames to hide that the sensor died. The log_tampering, sensitive_file_acess "
                "and persistence_activity sensors still have no heartbeat in this window, so their blind spot "
                "persists. Telemetry authentication stopped the rejected frames from reaching the pipeline, so "
                "nothing forged was analyzed as genuine. Keep the VM contained and do not trust any event "
                "from those channels."
            ),
            "rag": {"category": "log_tampering", "confidence": "MEDIUM", "score": 0.6, "dense_similarity": 0.58, "categories": ["log_tampering"], "hyde_degraded": False},
            "tokens": 262, "duration": 5.8,
        },
        {
            "events": [
                '[ebpf:ch9] TIME: 13:07:01  COMM: chmod            PID: 2072     PPID: 2071     UID: 1000   PATH: /tmp/rex_box/WTEpZSFwgb FLAGS: [CHMOD_CALLED]',
                '[ebpf:ch9] TIME: 13:07:01  COMM: nohup            PID: 2074     PPID: 2071     UID: 1000   PATH: /tmp/rex_box/WTEpZSFwgb FLAGS: [SUSPICIOUS_PATH]',
                '[ebpf:ch6] {"e":"dns_proc","c":"WTEpZSFwgb","p":2074,"u":1000,"sp":41070}',
                '[ebpf:ch6] {"e":"dns_proc","c":"WTEpZSFwgb","p":2074,"u":1000,"sp":46499}',
                '[ebpf:ch6] {"e":"dns_proc","c":"WTEpZSFwgb","p":2074,"u":1000,"sp":33233}',
                '[network:ch10] {"packet_number": 2012, "timestamp": "2026-12-10T16:07:02.518816+00:00", "ethernet": {"src_mac": "00:00:00:00:00:00", "dst_mac": "00:00:00:00:00:00", "type": "0x800"}, "network": {"version": 4, "src_ip": "127.0.0.1", "dst_ip": "127.0.0.53", "protocol_number": 17, "protocol_name": "UDP", "ttl": 64, "tos": 0, "identification": 51479, "flags": "DF", "fragment_offset": 0, "total_length": 55, "header_length": 20}, "transport": {"protocol": "UDP", "src_port": 41070, "dst_port": 53, "length": 35, "checksum": 65130}, "dns": {"id": 51628, "is_response": false, "opcode": 0, "rcode": 0, "queries": [{"name": "ipinfo.io", "type": 28, "class": 1}]}, "payload": {"size_bytes": 0}, "services": {"src_service": null, "dst_service": "domain"}, "process": {"pid": 664, "name": "systemd-resolved", "exe": "/lib/systemd/systemd-resolved", "cmdline": ["/lib/systemd/systemd-resolved"], "username": "systemd-resolve", "status": "sleeping", "create_time": "2026-12-10T16:02:39.630000+00:00", "ppid": 1}, "direction": "outbound", "raw_packet_size": 69}',
                '[network:ch10] {"packet_number": 2028, "timestamp": "2026-12-10T16:07:02.534085+00:00", "ethernet": {"src_mac": "00:00:00:00:00:00", "dst_mac": "00:00:00:00:00:00", "type": "0x800"}, "network": {"version": 4, "src_ip": "127.0.0.1", "dst_ip": "127.0.0.53", "protocol_number": 17, "protocol_name": "UDP", "ttl": 64, "tos": 0, "identification": 32974, "flags": "DF", "fragment_offset": 0, "total_length": 64, "header_length": 20}, "transport": {"protocol": "UDP", "src_port": 46499, "dst_port": 53, "length": 44, "checksum": 65139}, "dns": {"id": 1022, "is_response": false, "opcode": 0, "rcode": 0, "queries": [{"name": "ipv4.icanhazip.com", "type": 28, "class": 1}]}, "payload": {"size_bytes": 0}, "services": {"src_service": null, "dst_service": "domain"}, "process": {"pid": 664, "name": "systemd-resolved", "exe": "/lib/systemd/systemd-resolved", "cmdline": ["/lib/systemd/systemd-resolved"], "username": "systemd-resolve", "status": "sleeping", "create_time": "2026-12-10T16:02:39.630000+00:00", "ppid": 1}, "direction": "outbound", "raw_packet_size": 78}',
                '[network:ch10] {"packet_number": 2044, "timestamp": "2026-12-10T16:07:02.541085+00:00", "ethernet": {"src_mac": "00:00:00:00:00:00", "dst_mac": "00:00:00:00:00:00", "type": "0x800"}, "network": {"version": 4, "src_ip": "127.0.0.1", "dst_ip": "127.0.0.53", "protocol_number": 17, "protocol_name": "UDP", "ttl": 64, "tos": 0, "identification": 34167, "flags": "DF", "fragment_offset": 0, "total_length": 61, "header_length": 20}, "transport": {"protocol": "UDP", "src_port": 33233, "dst_port": 53, "length": 41, "checksum": 65136}, "dns": {"id": 28463, "is_response": false, "opcode": 0, "rcode": 0, "queries": [{"name": "www.trackip.net", "type": 28, "class": 1}]}, "payload": {"size_bytes": 0}, "services": {"src_service": null, "dst_service": "domain"}, "process": {"pid": 664, "name": "systemd-resolved", "exe": "/lib/systemd/systemd-resolved", "cmdline": ["/lib/systemd/systemd-resolved"], "username": "systemd-resolve", "status": "sleeping", "create_time": "2026-12-10T16:02:39.630000+00:00", "ppid": 1}, "direction": "outbound", "raw_packet_size": 75}',
            ]
            + [heartbeat_line(name, 10) for name in sorted(sensor_ports)],
            "response": (
                "VERDICT: THREAT\n"
                "SEVERITY: 4\n"
                "CONFIDENCE: HIGH\n"
                "ANALYSIS: I agree with the suspicious_exec category. The non-baseline eBPF events show a single "
                "uid=1000 process, chmod (pid 2072) setting permissions on /tmp/rex_box/WTEpZSFwgb at 13:07:01, "
                "followed immediately by nohup (pid 2074, PPID 2071) executing that same 32-bit Go ELF binary "
                "(Ransomware.Rex) with the SUSPICIOUS_PATH flag. This matches execution from a globally writable "
                "directory, a randomly generated binary name matching no known software, and a "
                "make-executable-then-run sequence in the same session.\n\n"
                "I partially agree with network_suspicious. At 16:07:02Z, the same process (pid 2074, WTEpZSFwgb) "
                "issued DNS queries attributed via dns_proc to ipinfo.io, ipv4.icanhazip.com and www.trackip.net "
                "through the local 127.0.0.53 stub instead of being misattributed to systemd-resolved. These are "
                "IP-geolocation and external-IP-check services commonly used by worms and P2P ransomware like "
                "Linux.Rex to fingerprint the host before scanning. Because the VM is network-isolated, no "
                "outbound TCP connection succeeded, stopping severity at 4 rather than 5. Preserve "
                "/tmp/rex_box/WTEpZSFwgb and inspect pid 2074."
            ),
            "rag": {"category": "suspicious_exec", "confidence": "MEDIUM", "score": 0.99, "dense_similarity": 0.44, "categories": ["suspicious_exec", "network_suspicious"], "hyde_degraded": False},
            "tokens": 156, "duration": 11.1,
        },
    ]

    for index, sensors in enumerate(healthy_heartbeat_sensors):
        batches_raw[index]["events"] = batches_raw[index]["events"] + [heartbeat_line(name, index + 1) for name in sensors]

    batches = []
    ebpf_total, network_total = 0, 0
    events_per_port = {}
    for i, b in enumerate(batches_raw):
        for line in b["events"]:
            tag = line[1:line.index("]")]
            events_per_port[tag] = events_per_port.get(tag, 0) + 1
            if tag.startswith("network"):
                network_total += 1
            else:
                ebpf_total += 1
        batches.append({
            "id": i + 1,
            "timestamp": ts[i],
            "events": b["events"],
            "event_count": len(b["events"]),
            "response": b["response"],
            "attack": None,
            "classification": classify_batch_response(
                b["response"],
                ClassificationContext(rag=b["rag"], external=False),
            ).to_dict(),
            "status": "complete",
            "tokens": b["tokens"],
            "duration": b["duration"],
            "rag": b["rag"],
            "llm_provider": DEMO_LLM_PROVIDER,
            "llm_model": DEMO_LLM_MODEL,
        })

    external_raw = [
        {
            "label": "Sample B - ESXi locker",
            "age": 95,
            "events": [
                "08:02:05.164969 UTC pid=163 procname=xargs func=execve exec_path=./uswW7SbL arg1=--encryption_path=/vmfs/volumes",
                "08:02:05.166286 UTC pid=161 procname=xargs func=fork ret=163",
                "08:02:05.170538 UTC pid=163 procname=uswW7SbL func=readlink buffer=/root/guild/uswW7SbL",
                "08:02:05.249822 UTC pid=163 procname=uswW7SbL func=fork ret=164",
                "08:02:05.301177 UTC pid=164 procname=sh func=execve exec_path=/bin/sh arg1=-c arg2=esxcli vm process list",
                "08:02:05.388410 UTC pid=166 procname=sh func=execve exec_path=/bin/sh arg1=-c arg2=esxcli vm process kill --type=force --world-id=5337229",
                "08:02:05.452903 UTC pid=168 procname=sh func=execve exec_path=/bin/sh arg1=-c arg2=pkill -9 vmx-*",
                "08:02:05.611045 UTC pid=163 procname=uswW7SbL func=open file_path=/vmfs/volumes/53e0ce7b-4dc3d26a/web01/web01.vmdk flags=O_RDWR",
                "08:02:05.611512 UTC pid=163 procname=uswW7SbL func=write fd=3 size=1048576",
                "08:02:05.704288 UTC pid=163 procname=uswW7SbL func=rename old=/vmfs/volumes/53e0ce7b-4dc3d26a/web01/web01.vmdk new=/vmfs/volumes/53e0ce7b-4dc3d26a/web01/web01.vmdk.akira",
                "08:02:05.704901 UTC pid=163 procname=uswW7SbL func=rename old=/vmfs/volumes/53e0ce7b-4dc3d26a/web01/web01.vmx new=/vmfs/volumes/53e0ce7b-4dc3d26a/web01/web01.vmx.akira",
                "08:02:05.705377 UTC pid=163 procname=uswW7SbL func=rename old=/vmfs/volumes/53e0ce7b-4dc3d26a/web01/web01.nvram new=/vmfs/volumes/53e0ce7b-4dc3d26a/web01/web01.nvram.akira",
                "08:02:05.731660 UTC pid=163 procname=uswW7SbL func=open file_path=/vmfs/volumes/53e0ce7b-4dc3d26a/web01/akira_readme.txt flags=O_WRONLY|O_CREAT",
                "08:02:05.790214 UTC pid=163 procname=uswW7SbL func=connect ip=203.0.113.58 port=12132 ret=0",
            ],
            "response": (
                "VERDICT: THREAT\n"
                "SEVERITY: 5\n"
                "CONFIDENCE: HIGH\n"
                "ANALYSIS: The log shows the full execution phase of a hypervisor-targeting ransomware. The binary "
                "uswW7SbL (PID 163) was started with --encryption_path=/vmfs/volumes, then its child shells ran "
                "esxcli vm process list, esxcli vm process kill --type=force --world-id=5337229 and pkill -9 vmx-*, "
                "which releases the file locks held by running virtual machines before encryption. The same process "
                "then renamed web01.vmdk, web01.vmx and web01.nvram to the same .akira suffix and created "
                "akira_readme.txt in that directory, matching the ransomware category (Base Criticality Level 5) at "
                "HIGH confidence. A single outbound connect to 203.0.113.58:12132 follows, and the External Search "
                "assessment for that address is malicious, which reinforces the verdict since the raw log shows the "
                "process itself opening the connection. The log shows file writes and renames, but not the content "
                "of the files, so encryption is strongly suspected rather than confirmed, and no data exfiltration "
                "is shown. Isolating the host and its datastore access is the immediate action."
            ),
            "rag": {"category": "ransomware", "confidence": "HIGH", "score": 3.12, "dense_similarity": 0.78, "categories": ["ransomware", "suspicious_exec"], "hyde_degraded": False},
            "search": {
                "performed": True,
                "terms": ["203.0.113.58"],
                "sources": [
                    {
                        "term": "203.0.113.58",
                        "title": "AbuseIPDB assessment: malicious — 96% abuse confidence, 41 report(s) in the last 180 days",
                        "url": "https://www.abuseipdb.com/check/203.0.113.58",
                        "snippet": "ISP: Example Hosting Ltd · Country: NL · Usage: Data Center/Web Hosting/Transit · Last reported: 2026-10-12T09:31:07+00:00",
                    },
                    {
                        "term": "203.0.113.58",
                        "title": "VirusTotal assessment: malicious — 14/94 engines flagged this IP as malicious (3 suspicious)",
                        "url": "https://www.virustotal.com/gui/ip-address/203.0.113.58",
                        "snippet": "AS owner: Example Hosting Ltd · Country: NL · Community reputation: -18",
                    },
                ],
                "note": None,
            },
            "tokens": 318, "duration": 7.4,
        },
        {
            "label": "Sample C - nightly backup job",
            "age": 40,
            "events": [
                "2026-10-14T02:00:01 cron[612]: (backup) CMD (/usr/local/bin/nightly-backup.sh)",
                "2026-10-14T02:00:02 pid=2210 comm=nightly-backup.sh execve /usr/bin/rsync -a --delete /srv/data /mnt/backup/daily",
                "2026-10-14T02:00:02 pid=2211 comm=rsync open /srv/data/reports/q3.xlsx O_RDONLY",
                "2026-10-14T02:00:03 pid=2211 comm=rsync open /srv/data/reports/q3.xlsx O_RDONLY",
                "2026-10-14T02:00:09 pid=2212 comm=rsync write /mnt/backup/daily/reports/q3.xlsx",
                "2026-10-14T02:03:40 pid=2230 comm=tar execve /usr/bin/tar -czf /mnt/backup/weekly/srv-data.tar.gz /srv/data",
                "2026-10-14T02:03:41 pid=2231 comm=gzip write /mnt/backup/weekly/srv-data.tar.gz",
                "2026-10-14T02:09:12 pid=2210 comm=nightly-backup.sh exit status=0",
            ],
            "response": (
                "VERDICT: SAFE\n"
                "SEVERITY: 1\n"
                "CONFIDENCE: HIGH\n"
                "ANALYSIS: All activity belongs to a scheduled backup job. cron (PID 612) started "
                "nightly-backup.sh, which ran rsync -a --delete from /srv/data to /mnt/backup/daily and tar -czf to "
                "produce srv-data.tar.gz, then exited with status 0. The files are read from the source and written "
                "to the backup destination under their original names, with no uniform suffix applied to the "
                "source tree, no ransom note, no virtual machine or process termination commands and no outbound "
                "network events. This is consistent with the normal backup and archive patterns, so no category "
                "was triggered. No further action needed."
            ),
            "rag": {"category": "UNKNOWN", "confidence": "LOW", "score": 0.09, "dense_similarity": 0.12, "categories": [], "hyde_degraded": False},
            "search": {"performed": False, "terms": [], "sources": [], "note": "No public indicators found in this batch."},
            "tokens": 156, "duration": 3.9,
        },
    ]
    external_batches = []
    for i, b in enumerate(external_raw):
        external_batches.append({
            "id": i + 1,
            "label": b["label"],
            "timestamp": now - b["age"],
            "events": b["events"],
            "event_count": len(b["events"]),
            "analyzed_events": len(b["events"]),
            "response": b["response"],
            "attack": None,
            "classification": classify_batch_response(
                b["response"],
                ClassificationContext(rag=b["rag"], search=b["search"], external=True),
            ).to_dict(),
            "search": b["search"],
            "status": "complete",
            "tokens": b["tokens"],
            "duration": b["duration"],
            "rag": b["rag"],
            "llm_provider": DEMO_LLM_PROVIDER,
            "llm_model": DEMO_LLM_MODEL,
        })

    for batch, ids in zip(batches, DEMO_ATTACK_IDS_MAIN):
        DEMO_VARIANTS["main"][batch["id"]] = _build_demo_variants(batch["response"], ids, batch["tokens"])
    for batch, ids in zip(external_batches, DEMO_ATTACK_IDS_EXTERNAL):
        DEMO_VARIANTS["external"][batch["id"]] = _build_demo_variants(batch["response"], ids, batch["tokens"])

    with state.lock:
        state.batches = batches
        state.batch_counter = len(batches)
        state.external_batches = external_batches
        state.external_counter = len(external_batches)
        state.total_events = ebpf_total + network_total
        state.ebpf_count = ebpf_total
        state.network_count = network_total
        state.events_per_port = events_per_port
        state.last_event_time = ts[-1]
        state.start_time = now - 8100
        state.host_running = True
        state.supervisor_running_count = 1
        state.ports = [f"/dev/pts/{n}" for n in range(7, 18)]
        state.host_ports = state.ports[:9]
        state.supervisor_ports = state.ports[9:]
        state.final_report = _empty_final_report_state()


def main():
    print("[pipeline_web] Starting Cerise Pipeline Web Dashboard...")

    if DEMO_MODE:
        print("[pipeline_web] DEMO MODE: seeding fake batches/dashboard data; VM Screen stays real.")
        rag_ready.set()
        seed_demo_batches()
    else:
        threading.Thread(target=init_rag_thread, daemon=True).start()

    entries = load_ports()
    if entries and vm_is_active():
        start_listeners(entries)
        state.vm_running = True
        print(f"[pipeline_web] Detected running VM, attached to {len(entries)} serial port(s)")
    else:
        print("[pipeline_web] No VM running yet. Use the dashboard's Start VM button.")

    state.vnc_proc = spawn_websockify()
    if state.vnc_proc:
        state.vnc_running = True
        print(f"[pipeline_web] websockify spawned on port {NOVNC_WS_PORT} (PID {state.vnc_proc.pid})")

    state.ttyd_proc = spawn_ttyd() if TTYD_ENABLED else None
    if not TTYD_ENABLED:
        print("[pipeline_web] ttyd host terminal disabled (set MALTRACE_TTYD=1 to enable)")
    if state.ttyd_proc:
        print(f"[pipeline_web] ttyd spawned on {TTYD_HOST}:{TTYD_PORT} (PID {state.ttyd_proc.pid})")

    threading.Thread(target=analysis_worker_thread, daemon=True).start()
    threading.Thread(target=external_worker_thread, daemon=True).start()
    threading.Thread(target=batch_timer_thread, daemon=True).start()
    threading.Thread(target=vm_metrics_thread, daemon=True).start()

    server = ThreadedHTTPServer((WEB_HOST, WEB_PORT), DashboardHandler)
    print(f"[pipeline_web] Dashboard available at http://localhost:{WEB_PORT}")
    print(f"[pipeline_web] Batch interval: {BATCH_INTERVAL}s")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[pipeline_web] Shutting down...")
        stop_listeners()
        if state.vnc_proc:
            state.vnc_proc.terminate()
            state.vnc_proc.wait()
        if state.ttyd_proc:
            state.ttyd_proc.terminate()
            state.ttyd_proc.wait()
        server.shutdown()
        print("[pipeline_web] Done.")


if __name__ == "__main__":
    main()
