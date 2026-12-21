import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import threading
import time
from typing import List, Optional, Tuple

from android_sandbox.domain.repositories import EventCallback
from android_sandbox.domain.use_cases.collect_telemetry import (
    CorrelateAndroidTelemetryUseCase,
    NetworkUidObservation,
    UidPackageRegistry,
)

FA_COUNTER_BYTES = 8
FA_IV_BYTES = 16
FA_TAG_BYTES = 16
FA_BLOCK_BYTES = 16
FA_OVERHEAD = FA_COUNTER_BYTES + FA_IV_BYTES + FA_TAG_BYTES
ENC_LABEL = b"cerise-enc"
MAC_LABEL = b"cerise-mac"
DEFAULT_REMOTE_AGENT = "/data/local/tmp/maltrace_android_agent"
DEFAULT_REMOTE_BPF_DIR = "/data/local/tmp/maltrace_bpf"
DEFAULT_REMOTE_LIBS_DIR = "/data/local/tmp/maltrace_libs"
BPF_OBJECT_FILENAMES = (
    "network_uid.bpf.o",
    "file_and_mass.bpf.o",
    "exec_and_priv.bpf.o",
    "binder_ipc.bpf.o",
)
LIBBPF_HOST_CANDIDATES = (
    "/usr/lib/x86_64-linux-gnu/libbpf.so.1",
    "/lib/x86_64-linux-gnu/libbpf.so.1",
    "/usr/lib64/libbpf.so.1",
)
_LDD_PATH_RE = re.compile(r"(/[^\s()]+)")


def derive_session_keys(session_key_hex: str) -> Tuple[bytes, bytes]:
    raw_key = bytes.fromhex(session_key_hex)
    if len(raw_key) != 16:
        raise ValueError("session_key_hex must be 32 hex chars (16 bytes)")
    enc_key = hmac.new(raw_key, ENC_LABEL, hashlib.sha256).digest()[:16]
    mac_key = hmac.new(raw_key, MAC_LABEL, hashlib.sha256).digest()
    return enc_key, mac_key


def verify_frame_hmac(mac_key: bytes, body: bytes) -> Tuple[bool, str, int]:
    if len(body) < FA_OVERHEAD + FA_BLOCK_BYTES:
        return False, "bad_format", 0
    cipher_len = len(body) - FA_OVERHEAD
    if cipher_len % FA_BLOCK_BYTES != 0:
        return False, "bad_format", 0
    signed_part = body[:-FA_TAG_BYTES]
    tag = body[-FA_TAG_BYTES:]
    expected = hmac.new(mac_key, signed_part, hashlib.sha256).digest()[:FA_TAG_BYTES]
    if not hmac.compare_digest(expected, tag):
        return False, "bad_mac", 0
    counter = struct.unpack_from(">Q", body, 0)[0]
    return True, "", counter


def decrypt_aes_cbc_pkcs7(enc_key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    proc = subprocess.run(
        [
            "openssl",
            "enc",
            "-aes-128-cbc",
            "-d",
            "-K",
            enc_key.hex(),
            "-iv",
            iv.hex(),
        ],
        input=ciphertext,
        capture_output=True,
        timeout=5,
    )
    if proc.returncode != 0:
        raise ValueError("AES decryption failed")
    return proc.stdout


class AuthenticatedFrameDecoder:
    def __init__(self, session_key_hex: str):
        self._enc_key, self._mac_key = derive_session_keys(session_key_hex)
        self._last_counter = 0

    def open_frame_body(self, body: bytes) -> Tuple[Optional[str], Optional[str]]:
        ok, reason, counter = verify_frame_hmac(self._mac_key, body)
        if not ok:
            return None, reason
        if counter <= self._last_counter:
            return None, "replay"
        iv = body[FA_COUNTER_BYTES:FA_COUNTER_BYTES + FA_IV_BYTES]
        ciphertext = body[FA_COUNTER_BYTES + FA_IV_BYTES:-FA_TAG_BYTES]
        try:
            plain = decrypt_aes_cbc_pkcs7(self._enc_key, iv, ciphertext)
        except (ValueError, OSError, subprocess.SubprocessError):
            return None, "decrypt_error"
        self._last_counter = counter
        return plain.decode("utf-8", errors="replace").strip(), None


def enrich_kernel_event_package(line: str, registry: Optional[UidPackageRegistry]) -> str:
    if registry is None or not line.startswith("{"):
        return line
    try:
        payload = json.loads(line)
    except ValueError:
        return line
    if not isinstance(payload, dict):
        return line
    uid = payload.get("u")
    pkg = str(payload.get("pkg") or "")
    if not isinstance(uid, int) or uid < 10000:
        return line
    if pkg and not pkg.startswith("u0_a") and not pkg.startswith("uid_"):
        return line
    resolved, _ = registry.resolve(uid)
    if resolved and resolved != pkg and not resolved.startswith("u0_a") and not resolved.startswith("uid_"):
        payload["pkg"] = resolved
        return json.dumps(payload, separators=(",", ":"))
    return line


def feed_kernel_network_correlation(line: str, correlator: CorrelateAndroidTelemetryUseCase) -> None:
    try:
        payload = json.loads(line)
    except ValueError:
        return
    if not isinstance(payload, dict) or payload.get("e") != "and_net":
        return
    uid = payload.get("u")
    ip_addr = str(payload.get("ip") or "")
    if ip_addr.startswith("::ffff:"):
        ip_addr = ip_addr[7:]
    port = payload.get("port")
    if isinstance(uid, int) and ip_addr and isinstance(port, int) and port > 0:
        pid = payload.get("p") if isinstance(payload.get("p"), int) else None
        correlator.record_kernel_connection(
            NetworkUidObservation(uid=uid, pid=pid, dst_ip=ip_addr, dst_port=port)
        )


def resolve_local_ebpf_build_dir() -> str:
    repo_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    candidate = os.path.join(repo_root, "modules", "android_ebpf", "build")
    return candidate if os.path.isdir(candidate) else ""


def parse_ldd_library_paths(ldd_output: str) -> List[str]:
    paths: List[str] = []
    seen = set()
    for line in (ldd_output or "").splitlines():
        if "=>" in line:
            right = line.split("=>", 1)[1]
            match = _LDD_PATH_RE.search(right)
        else:
            match = _LDD_PATH_RE.search(line)
        if not match:
            continue
        lib_path = match.group(1)
        if lib_path not in seen:
            seen.add(lib_path)
            paths.append(lib_path)
    return paths


def resolve_glibc_runtime_bundle(agent_bin: str) -> Tuple[str, List[str]]:
    if not agent_bin or not os.path.isfile(agent_bin):
        return "", []
    libbpf_path = next((p for p in LIBBPF_HOST_CANDIDATES if os.path.isfile(p)), "")
    targets = [agent_bin] + ([libbpf_path] if libbpf_path else [])
    collected: List[str] = []
    seen = set()
    if libbpf_path:
        collected.append(libbpf_path)
        seen.add(libbpf_path)
    for target in targets:
        try:
            proc = subprocess.run(["ldd", target], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode != 0:
            continue
        for lib_path in parse_ldd_library_paths(proc.stdout):
            if os.path.isfile(lib_path) and lib_path not in seen:
                seen.add(lib_path)
                collected.append(lib_path)
    loader_path = next((p for p in collected if os.path.basename(p).startswith("ld-linux")), "")
    return loader_path, collected


def build_remote_agent_command(
    adb_bin: str,
    serial: str,
    agent_remote_path: str,
    bpf_remote_dir: str,
    remote_libs_dir: str = "",
    loader_basename: str = "",
) -> List[str]:
    if remote_libs_dir and loader_basename:
        loader_remote = f"{remote_libs_dir.rstrip('/')}/{loader_basename}"
        return [
            adb_bin,
            "-s",
            serial,
            "shell",
            loader_remote,
            "--library-path",
            remote_libs_dir,
            agent_remote_path,
            "--bpf-dir",
            bpf_remote_dir,
        ]
    return [
        adb_bin,
        "-s",
        serial,
        "shell",
        agent_remote_path,
        "--bpf-dir",
        bpf_remote_dir,
    ]


class EbpfAdbStreamCollector:
    def __init__(
        self,
        adb_bin: str,
        serial: str,
        correlator: CorrelateAndroidTelemetryUseCase,
        registry: Optional[UidPackageRegistry] = None,
        agent_remote_path: str = DEFAULT_REMOTE_AGENT,
        bpf_remote_dir: str = DEFAULT_REMOTE_BPF_DIR,
        remote_libs_dir: str = DEFAULT_REMOTE_LIBS_DIR,
        local_build_dir: Optional[str] = None,
        auto_deploy: bool = True,
    ):
        self._adb_bin = adb_bin
        self._serial = serial
        self._correlator = correlator
        self._registry = registry
        self._agent_remote_path = agent_remote_path
        self._bpf_remote_dir = bpf_remote_dir
        self._remote_libs_dir = remote_libs_dir
        self._local_build_dir = resolve_local_ebpf_build_dir() if local_build_dir is None else local_build_dir
        self._auto_deploy = auto_deploy
        self._loader_basename = ""
        self._stop_event = threading.Event()
        self._proc: Optional[subprocess.Popen] = None
        self._thread: Optional[threading.Thread] = None

    def _adb_run(self, args: List[str], timeout: int = 20) -> Optional[subprocess.CompletedProcess]:
        if not self._adb_bin:
            return None
        try:
            return subprocess.run(
                [self._adb_bin, "-s", self._serial, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError):
            return None

    def _ensure_adb_root(self) -> None:
        uid_proc = self._adb_run(["shell", "id", "-u"], timeout=10)
        if uid_proc is not None and (uid_proc.stdout or "").strip() == "0":
            return
        self._adb_run(["root"], timeout=15)
        time.sleep(1.0)
        self._adb_run(["wait-for-device"], timeout=20)

    def _deploy_bundle_if_available(self) -> None:
        if not self._auto_deploy or not self._local_build_dir:
            return
        agent_local = os.path.join(self._local_build_dir, "maltrace_android_agent")
        bpf_locals = [os.path.join(self._local_build_dir, name) for name in BPF_OBJECT_FILENAMES]
        if not os.path.isfile(agent_local) or not all(os.path.isfile(p) for p in bpf_locals):
            return
        self._ensure_adb_root()
        self._adb_run(["shell", "mkdir", "-p", self._bpf_remote_dir, self._remote_libs_dir], timeout=10)
        self._adb_run(["push", agent_local, self._agent_remote_path], timeout=20)
        for obj_path in bpf_locals:
            self._adb_run(["push", obj_path, f"{self._bpf_remote_dir}/{os.path.basename(obj_path)}"], timeout=20)
        loader_path, libs = resolve_glibc_runtime_bundle(agent_local)
        if loader_path and libs:
            self._loader_basename = os.path.basename(loader_path)
            for lib_path in libs:
                target_name = os.path.basename(lib_path)
                self._adb_run(["push", lib_path, f"{self._remote_libs_dir}/{target_name}"], timeout=20)
            self._adb_run(
                ["shell", "chmod", "+x", self._agent_remote_path, f"{self._remote_libs_dir}/{self._loader_basename}"],
                timeout=10,
            )
        else:
            self._adb_run(["shell", "chmod", "+x", self._agent_remote_path], timeout=10)

    def start(self, on_event: EventCallback) -> None:
        self._stop_event.clear()
        self._deploy_bundle_if_available()
        self._thread = threading.Thread(target=self._run, args=(on_event,), daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._adb_bin:
            self._adb_run(["shell", "pkill", "-TERM", "-f", self._agent_remote_path], timeout=5)
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=3)
            except (OSError, subprocess.SubprocessError):
                pass
            self._proc = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _run(self, on_event: EventCallback) -> None:
        cmd = build_remote_agent_command(
            self._adb_bin,
            self._serial,
            self._agent_remote_path,
            self._bpf_remote_dir,
            remote_libs_dir=self._remote_libs_dir if self._loader_basename else "",
            loader_basename=self._loader_basename,
        )
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                errors="replace",
            )
        except OSError:
            return
        assert self._proc.stdout is not None
        for raw in self._proc.stdout:
            if self._stop_event.is_set():
                break
            line = raw.strip()
            if not line:
                continue
            line = enrich_kernel_event_package(line, self._registry)
            feed_kernel_network_correlation(line, self._correlator)
            on_event("ebpf:android_ebpf", line)
