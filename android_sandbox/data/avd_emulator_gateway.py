import glob
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
from typing import Dict, List, Optional, Tuple

from android_sandbox.domain.entities import (
    AndroidSnapshot,
    AndroidVmConfig,
    AvdInfo,
    NETWORK_POLICY_ISOLATED,
    NETWORK_POLICY_SINKHOLE,
)
from android_sandbox.domain.errors import EmulatorControlError, SnapshotOperationError

DEFAULT_CONSOLE_PORT = 5554
CONSOLE_TIMEOUT_SECONDS = 5.0
EMU_PID_FILENAME = "android_emu.pid"
EMU_STOP_WAIT_SECONDS = 15
_API_RE = re.compile(r"android-(\d+)")


def resolve_android_sdk_root() -> str:
    for env_key in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        val = os.environ.get(env_key, "").strip()
        if val and os.path.isdir(val):
            return val
    default_root = os.path.expanduser("~/Android/Sdk")
    return default_root if os.path.isdir(default_root) else ""


def resolve_emulator_bin(sdk_root: str) -> str:
    if sdk_root:
        candidate = os.path.join(sdk_root, "emulator", "emulator")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("emulator")
    return found or ""


def resolve_adb_bin(sdk_root: str) -> str:
    if sdk_root:
        candidate = os.path.join(sdk_root, "platform-tools", "adb")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    found = shutil.which("adb")
    return found or ""


def _read_kv_file(path: str) -> Dict[str, str]:
    result: Dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if "=" in line and not line.lstrip().startswith("#"):
                    key, val = line.split("=", 1)
                    result[key.strip()] = val.strip()
    except OSError:
        return {}
    return result


def parse_avd_directory(avd_name: str, avd_dir: str, sdk_root: str) -> AvdInfo:
    cfg = _read_kv_file(os.path.join(avd_dir, "config.ini"))
    abi = cfg.get("abi.type") or cfg.get("hw.cpu.arch") or "unknown"
    sysdir = cfg.get("image.sysdir.1", "")
    api_match = _API_RE.search(sysdir)
    api_level = int(api_match.group(1)) if api_match else None
    is_userdebug: Optional[bool] = None
    warnings: List[str] = []
    if sysdir and sdk_root:
        prop_path = os.path.join(sdk_root, sysdir.strip("/"), "build.prop")
        props = _read_kv_file(prop_path)
        build_type = props.get("ro.build.type", "")
        debuggable = props.get("ro.debuggable", "")
        if build_type or debuggable:
            is_userdebug = build_type in ("userdebug", "eng") or debuggable == "1"
            if not is_userdebug:
                warnings.append("Play Store/user build detected (ro.debuggable=0); adb root and eBPF require a google_apis/userdebug AVD")
    return AvdInfo(
        name=avd_name,
        api_level=api_level,
        abi=abi,
        target=sysdir,
        is_userdebug=is_userdebug,
        path=avd_dir,
        warnings=tuple(warnings),
    )


def build_emulator_command(
    emulator_bin: str,
    config: AndroidVmConfig,
    pcap_path: str,
    console_port: int = DEFAULT_CONSOLE_PORT,
) -> List[str]:
    cmd = [
        emulator_bin,
        "-avd",
        config.avd_name,
        "-port",
        str(console_port),
        "-memory",
        str(config.ram_mb),
        "-cores",
        str(config.cpus),
        "-no-window",
        "-no-audio",
        "-no-boot-anim",
        "-gpu",
        "swiftshader_indirect",
        "-tcpdump",
        pcap_path,
    ]
    if config.detonation:
        cmd.extend(["-read-only", "-no-snapshot-save"])
    if config.restore_snapshot:
        cmd.extend(["-snapshot", config.restore_snapshot])
    else:
        cmd.append("-no-snapshot-load")
    if config.custom_kernel_path:
        cmd.extend(["-kernel", config.custom_kernel_path])
    if config.network_policy == NETWORK_POLICY_SINKHOLE:
        cmd.extend(["-dns-server", "127.0.0.1"])
    elif config.network_policy == NETWORK_POLICY_ISOLATED:
        cmd.extend(["-dns-server", "198.51.100.1"])
    if config.detonation or config.network_policy in (NETWORK_POLICY_ISOLATED, NETWORK_POLICY_SINKHOLE):
        cmd.extend([
            "-wifi-user-mode-options",
            "restrict=on",
            "-network-user-mode-options",
            "restrict=on",
        ])
    return cmd


class AvdEmulatorGateway:
    def __init__(self, state_dir: str, sdk_root: Optional[str] = None, console_port: int = DEFAULT_CONSOLE_PORT):
        self._state_dir = state_dir
        self._sdk_root = resolve_android_sdk_root() if sdk_root is None else sdk_root
        self._console_port = console_port
        self._proc: Optional[subprocess.Popen] = None
        self._pid: Optional[int] = None
        self._serial: Optional[str] = None
        self._pcap_path: str = ""

    def _pid_file(self) -> str:
        return os.path.join(self._state_dir, EMU_PID_FILENAME)

    def _avd_home(self) -> str:
        return os.environ.get("ANDROID_AVD_HOME") or os.path.expanduser("~/.android/avd")

    def list_avds(self) -> List[AvdInfo]:
        avds: List[AvdInfo] = []
        seen = set()
        avd_home = self._avd_home()
        if os.path.isdir(avd_home):
            for ini_path in sorted(glob.glob(os.path.join(avd_home, "*.ini"))):
                name = os.path.splitext(os.path.basename(ini_path))[0]
                meta = _read_kv_file(ini_path)
                avd_dir = meta.get("path") or os.path.join(avd_home, f"{name}.avd")
                avds.append(parse_avd_directory(name, avd_dir, self._sdk_root))
                seen.add(name)
        emu_bin = resolve_emulator_bin(self._sdk_root)
        if emu_bin and not avds:
            try:
                proc = subprocess.run([emu_bin, "-list-avds"], capture_output=True, text=True, timeout=10)
                if proc.returncode == 0:
                    for line in proc.stdout.splitlines():
                        name = line.strip()
                        if name and name not in seen:
                            avds.append(AvdInfo(name=name))
                            seen.add(name)
            except (OSError, subprocess.SubprocessError):
                pass
        return avds

    def start(self, config: AndroidVmConfig) -> Tuple[int, str, str]:
        emu_bin = resolve_emulator_bin(self._sdk_root)
        if not emu_bin:
            raise EmulatorControlError("Android emulator binary not found; set ANDROID_SDK_ROOT")
        if config.custom_kernel_path and not os.path.isfile(config.custom_kernel_path):
            raise EmulatorControlError(f"Custom kernel file not found: {config.custom_kernel_path}")
        pcap_dir = tempfile.mkdtemp(prefix="maltrace_android_")
        self._pcap_path = os.path.join(pcap_dir, "capture.pcap")
        cmd = build_emulator_command(emu_bin, config, self._pcap_path, self._console_port)
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                start_new_session=True,
            )
        except OSError as exc:
            raise EmulatorControlError(f"Failed to launch Android emulator: {exc}") from exc
        self._pid = self._proc.pid
        self._serial = f"emulator-{self._console_port}"
        try:
            with open(self._pid_file(), "w", encoding="utf-8") as fh:
                fh.write(str(self._pid))
        except OSError:
            pass
        return self._pid, self._serial, self._pcap_path

    def stop(self) -> None:
        if self._serial:
            try:
                self._console_command("kill")
            except EmulatorControlError:
                pass
        if self._proc is not None:
            try:
                self._proc.wait(timeout=EMU_STOP_WAIT_SECONDS)
            except subprocess.TimeoutExpired:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
            self._proc = None
        elif self._pid is not None:
            try:
                os.kill(self._pid, 15)
            except OSError:
                pass
        self._pid = None
        self._serial = None
        if os.path.isfile(self._pid_file()):
            try:
                os.unlink(self._pid_file())
            except OSError:
                pass

    def pause(self) -> None:
        self._console_command("avd pause")

    def resume(self) -> None:
        self._console_command("avd resume")

    def is_running(self) -> bool:
        if self._proc is not None:
            return self._proc.poll() is None
        return False

    def get_pid(self) -> Optional[int]:
        if self.is_running():
            return self._pid
        return None

    def get_serial(self) -> Optional[str]:
        if self.is_running():
            return self._serial
        return None

    def _console_auth_token(self) -> str:
        token_path = os.path.expanduser("~/.emulator_console_auth_token")
        try:
            with open(token_path, "r", encoding="utf-8") as fh:
                return fh.read().strip()
        except OSError:
            return ""

    def _console_command(self, command: str) -> str:
        try:
            with socket.create_connection(("127.0.0.1", self._console_port), timeout=CONSOLE_TIMEOUT_SECONDS) as sock:
                sock.settimeout(CONSOLE_TIMEOUT_SECONDS)
                sock.recv(4096)
                token = self._console_auth_token()
                if token:
                    sock.sendall(f"auth {token}\n".encode("ascii"))
                    sock.recv(4096)
                sock.sendall(f"{command}\n".encode("ascii"))
                time.sleep(0.1)
                reply = sock.recv(8192).decode("utf-8", errors="replace")
                if "KO:" in reply:
                    raise EmulatorControlError(reply.strip())
                return reply
        except OSError as exc:
            raise EmulatorControlError(f"Emulator console command '{command}' failed: {exc}") from exc

    def list_snapshots(self, avd_name: str) -> List[AndroidSnapshot]:
        avd_dir = os.path.join(self._avd_home(), f"{avd_name}.avd", "snapshots")
        if not os.path.isdir(avd_dir):
            return []
        snaps: List[AndroidSnapshot] = []
        for entry in sorted(os.listdir(avd_dir)):
            full = os.path.join(avd_dir, entry)
            if os.path.isdir(full):
                mtime = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(full)))
                snaps.append(AndroidSnapshot(tag=entry, created_at=mtime, size_bytes=0))
        return snaps

    def create_snapshot(self, tag: str) -> None:
        try:
            self._console_command(f"avd snapshot save {tag}")
        except EmulatorControlError as exc:
            raise SnapshotOperationError(str(exc)) from exc

    def restore_snapshot(self, tag: str) -> None:
        try:
            self._console_command(f"avd snapshot load {tag}")
        except EmulatorControlError as exc:
            raise SnapshotOperationError(str(exc)) from exc

    def delete_snapshot(self, avd_name: str, tag: str) -> None:
        if self.is_running():
            try:
                self._console_command(f"avd snapshot del {tag}")
                return
            except EmulatorControlError as exc:
                raise SnapshotOperationError(str(exc)) from exc
        snap_dir = os.path.join(self._avd_home(), f"{avd_name}.avd", "snapshots", tag)
        if not os.path.isdir(snap_dir):
            raise SnapshotOperationError(f"Snapshot '{tag}' not found")
        try:
            shutil.rmtree(snap_dir)
        except OSError as exc:
            raise SnapshotOperationError(f"Failed to remove snapshot '{tag}': {exc}") from exc
