from typing import Callable, Dict, List, Optional, Protocol, Tuple

from android_sandbox.domain.entities import (
    AndroidKernelCapabilities,
    AndroidSnapshot,
    AndroidVmConfig,
    ApkStaticProfile,
    AvdInfo,
    DetonationGateReport,
)

EventCallback = Callable[[str, str], None]


class EmulatorRuntimeGateway(Protocol):
    def list_avds(self) -> List[AvdInfo]:
        ...

    def start(self, config: AndroidVmConfig) -> Tuple[int, str, str]:
        ...

    def stop(self) -> None:
        ...

    def pause(self) -> None:
        ...

    def resume(self) -> None:
        ...

    def is_running(self) -> bool:
        ...

    def get_pid(self) -> Optional[int]:
        ...

    def get_serial(self) -> Optional[str]:
        ...

    def list_snapshots(self, avd_name: str) -> List[AndroidSnapshot]:
        ...

    def create_snapshot(self, tag: str) -> None:
        ...

    def restore_snapshot(self, tag: str) -> None:
        ...

    def delete_snapshot(self, avd_name: str, tag: str) -> None:
        ...


class AdbControlGateway(Protocol):
    def wait_for_boot(self, serial: str, timeout_seconds: int) -> None:
        ...

    def inspect_kernel_capabilities(self, serial: str) -> AndroidKernelCapabilities:
        ...

    def verify_isolation(self, serial: str) -> bool:
        ...

    def read_packages_list(self, serial: str) -> Dict[int, str]:
        ...

    def install_apk(self, serial: str, apk_path: str, auto_grant: bool) -> None:
        ...

    def launch_component(self, serial: str, package_name: str, component: str) -> str:
        ...

    def send_keyevent(self, serial: str, keycode: int) -> None:
        ...

    def send_tap(self, serial: str, x: int, y: int) -> None:
        ...

    def send_swipe(self, serial: str, coords: Tuple[int, int, int, int], duration_ms: int = 220) -> None:
        ...

    def send_text(self, serial: str, text: str) -> None:
        ...

    def capture_screenshot(self, serial: str) -> bytes:
        ...


class ApkInspectorGateway(Protocol):
    def inspect(self, apk_path: str, avd_abi: str) -> ApkStaticProfile:
        ...


class TelemetryCollectorGateway(Protocol):
    def start(self, on_event: EventCallback) -> None:
        ...

    def stop(self) -> None:
        ...

    def is_running(self) -> bool:
        ...


class FridaHookGateway(Protocol):
    def attach(self, serial: str, package_name: str, on_event: EventCallback) -> None:
        ...

    def detach(self) -> None:
        ...

    def is_attached(self) -> bool:
        ...


class GateVerifierGateway(Protocol):
    def build_gate_report(self, config: AndroidVmConfig, serial: str, ebpf_loaded: bool) -> DetonationGateReport:
        ...
