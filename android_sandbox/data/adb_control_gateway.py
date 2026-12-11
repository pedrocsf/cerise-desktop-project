import subprocess
import time
from typing import Dict, List, Tuple

from android_sandbox.domain.entities import AndroidKernelCapabilities
from android_sandbox.domain.errors import ApkInspectionError, EmulatorControlError

ADB_DEFAULT_TIMEOUT = 20
ADB_INSTALL_TIMEOUT = 120
BOOT_POLL_INTERVAL = 2.0
DEFAULT_SWIPE_DURATION_MS = 220
ISOLATION_PROBE_TARGETS = ("10.0.2.2:8080", "10.0.2.2:6080", "10.0.2.2:7682", "1.1.1.1:53")


def parse_packages_list_text(text: str) -> Dict[int, str]:
    mapping: Dict[int, str] = {}
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            try:
                mapping[int(parts[1])] = parts[0]
            except ValueError:
                continue
    return mapping


def parse_kernel_config_flags(config_text: str) -> Dict[str, bool]:
    flags = {
        "CONFIG_BPF_SYSCALL": False,
        "CONFIG_KPROBES": False,
        "CONFIG_TRACEPOINTS": False,
        "CONFIG_DEBUG_INFO_BTF": False,
        "CONFIG_ANDROID_BINDER_IPC": False,
        "CONFIG_BPF_LSM": False,
    }
    for line in (config_text or "").splitlines():
        for key in flags:
            if line.startswith(key + "=y") or line.startswith(key + "=m"):
                flags[key] = True
    return flags


class AdbControlGatewayImpl:
    def __init__(self, adb_bin: str):
        self._adb_bin = adb_bin

    def _run(self, serial: str, args: List[str], timeout: int = ADB_DEFAULT_TIMEOUT) -> subprocess.CompletedProcess:
        if not self._adb_bin:
            raise EmulatorControlError("adb binary not found")
        try:
            return subprocess.run(
                [self._adb_bin, "-s", serial, *args],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise EmulatorControlError(f"adb {' '.join(args)} failed: {exc}") from exc

    def _shell(self, serial: str, shell_args: List[str], timeout: int = ADB_DEFAULT_TIMEOUT) -> str:
        proc = self._run(serial, ["shell", *shell_args], timeout=timeout)
        return (proc.stdout or "").strip()

    def wait_for_boot(self, serial: str, timeout_seconds: int = 180) -> None:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            try:
                val = self._shell(serial, ["getprop", "sys.boot_completed"], timeout=10)
                if val == "1":
                    return
            except EmulatorControlError:
                pass
            time.sleep(BOOT_POLL_INTERVAL)
        raise EmulatorControlError(f"Timed out waiting for Android boot ({serial})")

    def inspect_kernel_capabilities(self, serial: str) -> AndroidKernelCapabilities:
        release = self._shell(serial, ["uname", "-r"]) or "unknown"
        abi = self._shell(serial, ["getprop", "ro.product.cpu.abi"]) or "x86_64"
        build_type = self._shell(serial, ["getprop", "ro.build.type"])
        debuggable = self._shell(serial, ["getprop", "ro.debuggable"])
        is_rootable = build_type in ("userdebug", "eng") or debuggable == "1"
        btf_check = self._shell(serial, ["test", "-r", "/sys/kernel/btf/vmlinux", "&&", "echo", "yes"])
        config_text = self._shell(serial, ["zcat", "/proc/config.gz"])
        flags = parse_kernel_config_flags(config_text)
        warnings: List[str] = []
        if not is_rootable:
            warnings.append("AVD image is a user build (ro.debuggable=0); switch to a google_apis/userdebug AVD for eBPF")
        if not config_text:
            warnings.append("/proc/config.gz not readable; kernel flags inferred conservatively")
        return AndroidKernelCapabilities(
            kernel_release=release,
            has_bpf_syscall=flags["CONFIG_BPF_SYSCALL"],
            has_kprobes=flags["CONFIG_KPROBES"],
            has_tracepoints=flags["CONFIG_TRACEPOINTS"],
            has_btf=flags["CONFIG_DEBUG_INFO_BTF"] or btf_check == "yes",
            has_binder_ipc=flags["CONFIG_ANDROID_BINDER_IPC"],
            has_bpf_lsm=flags["CONFIG_BPF_LSM"],
            is_rootable=is_rootable,
            abi=abi,
            warnings=tuple(warnings),
        )

    def verify_isolation(self, serial: str) -> bool:
        for target in ISOLATION_PROBE_TARGETS:
            host, port = target.split(":", 1)
            out = self._shell(
                serial,
                ["toybox", "nc", "-w", "1", "-z", host, port, "&&", "echo", "OPEN", "||", "echo", "BLOCKED"],
                timeout=10,
            )
            if "OPEN" in out:
                return False
        return True

    def read_packages_list(self, serial: str) -> Dict[int, str]:
        raw = self._shell(serial, ["cat", "/data/system/packages.list"])
        if raw:
            return parse_packages_list_text(raw)
        fallback = self._shell(serial, ["pm", "list", "packages", "-U"])
        mapping: Dict[int, str] = {}
        for line in fallback.splitlines():
            if line.startswith("package:") and " uid:" in line:
                left, right = line.split(" uid:", 1)
                pkg = left[len("package:"):].strip()
                try:
                    mapping[int(right.strip().split(",")[0])] = pkg
                except ValueError:
                    continue
        return mapping

    def install_apk(self, serial: str, apk_path: str, auto_grant: bool = True) -> None:
        args = ["install", "-r"]
        if auto_grant:
            args.append("-g")
        args.append(apk_path)
        proc = self._run(serial, args, timeout=ADB_INSTALL_TIMEOUT)
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        if proc.returncode != 0 or "Failure" in combined:
            raise ApkInspectionError(f"adb install failed: {combined.strip()[:300]}")

    def launch_component(self, serial: str, package_name: str, component: str = "") -> str:
        if component:
            target = component if "/" in component else f"{package_name}/{component}"
            self._shell(serial, ["am", "start", "-n", target])
            return target
        self._shell(serial, ["monkey", "-p", package_name, "-c", "android.intent.category.LAUNCHER", "1"])
        return package_name

    def send_keyevent(self, serial: str, keycode: int) -> None:
        self._shell(serial, ["input", "keyevent", str(keycode)])

    def send_tap(self, serial: str, x: int, y: int) -> None:
        self._shell(serial, ["input", "tap", str(x), str(y)])

    def send_swipe(
        self, serial: str, coords: Tuple[int, int, int, int], duration_ms: int = DEFAULT_SWIPE_DURATION_MS
    ) -> None:
        x1, y1, x2, y2 = coords
        self._shell(serial, ["input", "swipe", str(x1), str(y1), str(x2), str(y2), str(int(duration_ms))])

    def send_text(self, serial: str, text: str) -> None:
        safe = "".join(ch for ch in (text or "") if 32 <= ord(ch) < 127 and ch not in "'\";|&`$\\")
        if safe:
            self._shell(serial, ["input", "text", safe.replace(" ", "%s")])

    def capture_screenshot(self, serial: str) -> bytes:
        if not self._adb_bin:
            raise EmulatorControlError("adb binary not found")
        try:
            proc = subprocess.run(
                [self._adb_bin, "-s", serial, "exec-out", "screencap", "-p"],
                capture_output=True,
                timeout=10,
            )
            if proc.returncode != 0 or not proc.stdout:
                raise EmulatorControlError("screencap returned empty output")
            return proc.stdout
        except (OSError, subprocess.SubprocessError) as exc:
            raise EmulatorControlError(f"screencap failed: {exc}") from exc
