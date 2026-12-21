from dataclasses import dataclass
from typing import Optional

from android_sandbox.domain.entities import (
    AndroidKernelCapabilities,
    AndroidVmConfig,
    DetonationGateReport,
    NETWORK_POLICY_ISOLATED,
    NETWORK_POLICY_SINKHOLE,
)
from android_sandbox.domain.errors import AvdNotFoundError, DetonationGateError, EmulatorControlError
from android_sandbox.domain.repositories import AdbControlGateway, EmulatorRuntimeGateway

BOOT_WAIT_TIMEOUT_SECONDS = 180


@dataclass(frozen=True)
class StartAndroidSandboxResult:
    pid: int
    serial: str
    pcap_path: str
    capabilities: Optional[AndroidKernelCapabilities]
    gates: DetonationGateReport


class StartAndroidSandboxUseCase:
    def __init__(self, runtime: EmulatorRuntimeGateway, adb: AdbControlGateway):
        self._runtime = runtime
        self._adb = adb

    def execute(self, config: AndroidVmConfig) -> StartAndroidSandboxResult:
        if self._runtime.is_running():
            raise EmulatorControlError("Android emulator is already running")
        errors = config.validate()
        if errors:
            raise DetonationGateError("; ".join(errors))
        if not config.avd_name:
            raise AvdNotFoundError("avd_name is required to start the Android emulator")
        available = {avd.name for avd in self._runtime.list_avds()}
        if available and config.avd_name not in available:
            raise AvdNotFoundError(f"AVD '{config.avd_name}' was not found locally")
        pid, serial, pcap_path = self._runtime.start(config)
        try:
            self._adb.wait_for_boot(serial, BOOT_WAIT_TIMEOUT_SECONDS)
            capabilities = self._adb.inspect_kernel_capabilities(serial)
            host_blocked = self._adb.verify_isolation(serial) if config.detonation else False
        except Exception:
            self._runtime.stop()
            raise
        network_isolated = config.network_policy in (NETWORK_POLICY_ISOLATED, NETWORK_POLICY_SINKHOLE)
        warnings = list(capabilities.warnings)
        if not capabilities.ebpf_ready:
            warnings.append(
                "eBPF unavailable (" + ", ".join(capabilities.missing_requirements) + "); running host/framework channels only"
            )
        gates = DetonationGateReport(
            read_only_disk=config.detonation,
            no_snapshot_save=config.detonation,
            network_isolated=network_isolated,
            host_loopback_blocked=host_blocked,
            ebpf_loaded=capabilities.ebpf_ready,
            frida_enabled=config.frida_hooks_enabled,
            warnings=tuple(warnings),
        )
        if config.detonation and not gates.isolation_passed:
            self._runtime.stop()
            raise DetonationGateError("Detonation isolation gate failed: host loopback or network is reachable")
        return StartAndroidSandboxResult(
            pid=pid,
            serial=serial,
            pcap_path=pcap_path,
            capabilities=capabilities,
            gates=gates,
        )
