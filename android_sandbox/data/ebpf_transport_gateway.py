import hashlib
import hmac
import json
import struct
import subprocess
import threading
from typing import Optional, Tuple

from android_sandbox.domain.repositories import EventCallback
from android_sandbox.domain.use_cases.collect_telemetry import (
    CorrelateAndroidTelemetryUseCase,
    NetworkUidObservation,
)

FA_COUNTER_BYTES = 8
FA_IV_BYTES = 16
FA_TAG_BYTES = 16
FA_BLOCK_BYTES = 16
FA_OVERHEAD = FA_COUNTER_BYTES + FA_IV_BYTES + FA_TAG_BYTES
ENC_LABEL = b"cerise-enc"
MAC_LABEL = b"cerise-mac"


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


def feed_kernel_network_correlation(line: str, correlator: CorrelateAndroidTelemetryUseCase) -> None:
    try:
        payload = json.loads(line)
    except ValueError:
        return
    if not isinstance(payload, dict) or payload.get("e") != "and_net":
        return
    uid = payload.get("u")
    ip_addr = str(payload.get("ip") or "")
    port = payload.get("port")
    if isinstance(uid, int) and ip_addr and isinstance(port, int) and port > 0:
        pid = payload.get("p") if isinstance(payload.get("p"), int) else None
        correlator.record_kernel_connection(
            NetworkUidObservation(uid=uid, pid=pid, dst_ip=ip_addr, dst_port=port)
        )


class EbpfAdbStreamCollector:
    def __init__(
        self,
        adb_bin: str,
        serial: str,
        correlator: CorrelateAndroidTelemetryUseCase,
        agent_remote_path: str = "/data/local/tmp/maltrace_android_agent",
        bpf_remote_dir: str = "/data/local/tmp/maltrace_bpf",
    ):
        self._adb_bin = adb_bin
        self._serial = serial
        self._correlator = correlator
        self._agent_remote_path = agent_remote_path
        self._bpf_remote_dir = bpf_remote_dir
        self._stop_event = threading.Event()
        self._proc: Optional[subprocess.Popen] = None
        self._thread: Optional[threading.Thread] = None

    def start(self, on_event: EventCallback) -> None:
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, args=(on_event,), daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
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
        cmd = [
            self._adb_bin,
            "-s",
            self._serial,
            "shell",
            self._agent_remote_path,
            "--bpf-dir",
            self._bpf_remote_dir,
        ]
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
            feed_kernel_network_correlation(line, self._correlator)
            on_event("ebpf:android_ebpf", line)
