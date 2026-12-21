import os
import shutil
import tempfile
import threading
from typing import Dict, Optional, Tuple

from android_sandbox.data.adb_control_gateway import AdbControlGatewayImpl
from android_sandbox.data.apk_static_inspector import ApkStaticInspector
from android_sandbox.data.avd_emulator_gateway import (
    AvdEmulatorGateway,
    resolve_adb_bin,
    resolve_android_sdk_root,
)
from android_sandbox.data.ebpf_transport_gateway import EbpfAdbStreamCollector
from android_sandbox.data.framework_audit_collector import FrameworkAuditCollector
from android_sandbox.data.frida_hook_collector import FridaHookCollector
from android_sandbox.data.host_pcap_collector import HostPcapCollector
from android_sandbox.data.screen_stream_gateway import AndroidScreenGateway
from android_sandbox.domain.entities import (
    AndroidKernelCapabilities,
    AndroidVmConfig,
    ApkStaticProfile,
    DetonationGateReport,
    DetonationRequest,
    DetonationResult,
    MAX_APK_UPLOAD_BYTES,
)
from android_sandbox.domain.errors import (
    AndroidSandboxError,
    ApkInspectionError,
    AvdNotFoundError,
    DetonationGateError,
    EmulatorControlError,
    SnapshotOperationError,
)
from android_sandbox.domain.repositories import (
    AdbControlGateway,
    ApkInspectorGateway,
    EmulatorRuntimeGateway,
    EventCallback,
    FridaHookGateway,
)
from android_sandbox.domain.use_cases.check_kernel_caps import CheckAndroidKernelCapabilitiesUseCase
from android_sandbox.domain.use_cases.collect_telemetry import (
    CorrelateAndroidTelemetryUseCase,
    UidPackageRegistry,
)
from android_sandbox.domain.use_cases.detonate_apk import DetonateApkUseCase
from android_sandbox.domain.use_cases.inspect_apk import InspectApkStaticProfileUseCase
from android_sandbox.domain.use_cases.list_avds import ListAvailableAvdsUseCase
from android_sandbox.domain.use_cases.manage_snapshots import (
    CreateAndroidSnapshotUseCase,
    DeleteAndroidSnapshotUseCase,
    ListAndroidSnapshotsUseCase,
    RestoreAndroidSnapshotUseCase,
)
from android_sandbox.domain.use_cases.start_android_vm import StartAndroidSandboxUseCase
from android_sandbox.domain.use_cases.stop_android_vm import StopAndroidSandboxUseCase
from android_sandbox.presentation.views.android_serializers import (
    serialize_android_status,
    serialize_apk_profile,
    serialize_avd_list,
    serialize_detonation_result,
    serialize_snapshot_list,
)


class AndroidApiController:
    def __init__(
        self,
        state_dir: str,
        on_telemetry_event: EventCallback,
        runtime: Optional[EmulatorRuntimeGateway] = None,
        adb: Optional[AdbControlGateway] = None,
        inspector: Optional[ApkInspectorGateway] = None,
        frida: Optional[FridaHookGateway] = None,
    ):
        sdk_root = resolve_android_sdk_root()
        self._adb_bin = resolve_adb_bin(sdk_root)
        self._runtime = runtime if runtime is not None else AvdEmulatorGateway(state_dir, sdk_root=sdk_root)
        self._adb = adb if adb is not None else AdbControlGatewayImpl(self._adb_bin)
        self._inspector = inspector if inspector is not None else ApkStaticInspector()
        self._frida = frida if frida is not None else FridaHookCollector()
        self._screen = AndroidScreenGateway(self._runtime, self._adb)
        self._on_event = on_telemetry_event
        self._registry = UidPackageRegistry()
        self._correlator = CorrelateAndroidTelemetryUseCase(self._registry)
        self._lock = threading.Lock()
        self._config = AndroidVmConfig()
        self._capabilities: Optional[AndroidKernelCapabilities] = None
        self._gates: Optional[DetonationGateReport] = None
        self._active_apk: Optional[ApkStaticProfile] = None
        self._detonation: Optional[DetonationResult] = None
        self._pcap_collector: Optional[HostPcapCollector] = None
        self._framework_collector: Optional[FrameworkAuditCollector] = None
        self._ebpf_collector: Optional[EbpfAdbStreamCollector] = None
        self._apk_staging_dir = tempfile.mkdtemp(prefix="maltrace_apk_")

    def cleanup(self) -> None:
        self._stop_collectors()
        if os.path.isdir(self._apk_staging_dir):
            shutil.rmtree(self._apk_staging_dir, ignore_errors=True)

    def _stop_collectors(self) -> None:
        self._frida.detach()
        for collector in (self._ebpf_collector, self._pcap_collector, self._framework_collector):
            if collector is not None:
                collector.stop()
        self._ebpf_collector = None
        self._pcap_collector = None
        self._framework_collector = None

    def _collector_states(self) -> Dict[str, bool]:
        return {
            "android_ebpf": bool(self._ebpf_collector and self._ebpf_collector.is_running()),
            "android_host_net": bool(self._pcap_collector and self._pcap_collector.is_running()),
            "android_sys_audit": bool(self._framework_collector and self._framework_collector.is_running()),
            "android_frida_hook": self._frida.is_attached(),
        }

    def get_pid(self) -> Optional[int]:
        return self._runtime.get_pid()

    def is_running(self) -> bool:
        return self._runtime.is_running()

    def get_status_summary(self) -> Dict[str, object]:
        with self._lock:
            return serialize_android_status(
                config=self._config,
                running=self._runtime.is_running(),
                capabilities=self._capabilities,
                gates=self._gates,
                active_apk=self._active_apk,
                detonation=self._detonation,
                collectors=self._collector_states(),
            )

    def build_batch_context(self) -> Dict[str, object]:
        with self._lock:
            return {
                "avd_name": self._config.avd_name,
                "network_policy": self._config.network_policy,
                "frida_hooks_enabled": self._config.frida_hooks_enabled,
                "gates": self._gates.to_dict() if self._gates is not None else None,
                "apk_profile": self._active_apk.to_dict() if self._active_apk is not None else None,
                "detonation": self._detonation.to_dict() if self._detonation is not None else None,
            }

    def get_active_apk_dict(self) -> Optional[Dict[str, object]]:
        with self._lock:
            return self._active_apk.to_dict() if self._active_apk is not None else None

    def handle_list_avds(self) -> Tuple[int, Dict[str, object]]:
        avds = ListAvailableAvdsUseCase(self._runtime).execute()
        with self._lock:
            if not self._config.avd_name and avds:
                self._config = AndroidVmConfig(
                    avd_name=avds[0].name,
                    ram_mb=self._config.ram_mb,
                    cpus=self._config.cpus,
                    detonation=self._config.detonation,
                    restore_snapshot=self._config.restore_snapshot,
                    network_policy=self._config.network_policy,
                    frida_hooks_enabled=self._config.frida_hooks_enabled,
                    custom_kernel_path=self._config.custom_kernel_path,
                    dns_sinkhole_port=self._config.dns_sinkhole_port,
                )
        return 200, serialize_avd_list(avds)

    def handle_get_config(self) -> Tuple[int, Dict[str, object]]:
        with self._lock:
            return 200, {**self._config.to_dict(), "running": self._runtime.is_running()}

    def handle_update_config(self, body: Dict[str, object]) -> Tuple[int, Dict[str, object]]:
        with self._lock:
            cur = self._config
        try:
            updated = AndroidVmConfig(
                avd_name=str(body.get("avd_name", cur.avd_name)).strip(),
                ram_mb=int(body.get("ram_mb", cur.ram_mb)),
                cpus=int(body.get("cpus", cur.cpus)),
                detonation=bool(body.get("detonation", cur.detonation)),
                restore_snapshot=str(body.get("restore_snapshot", cur.restore_snapshot)).strip(),
                network_policy=str(body.get("network_policy", cur.network_policy)).strip(),
                frida_hooks_enabled=bool(body.get("frida_hooks_enabled", cur.frida_hooks_enabled)),
                custom_kernel_path=str(body.get("custom_kernel_path", cur.custom_kernel_path)).strip(),
                dns_sinkhole_port=int(body.get("dns_sinkhole_port", cur.dns_sinkhole_port)),
            )
        except (TypeError, ValueError):
            return 400, {"error": "Invalid Android configuration value types"}
        errors = updated.validate()
        if errors:
            return 400, {"error": "; ".join(errors)}
        with self._lock:
            self._config = updated
        return 200, {"status": "ok", **updated.to_dict()}

    def handle_check_capabilities(self) -> Tuple[int, Dict[str, object]]:
        try:
            caps = CheckAndroidKernelCapabilitiesUseCase(self._runtime, self._adb).execute()
        except EmulatorControlError as exc:
            return 409, {"error": str(exc)}
        with self._lock:
            self._capabilities = caps
        return 200, {"capabilities": caps.to_dict()}

    def start_sandbox(self) -> Tuple[bool, str]:
        with self._lock:
            cfg = self._config
            self._detonation = None
        try:
            result = StartAndroidSandboxUseCase(self._runtime, self._adb).execute(cfg)
        except (AvdNotFoundError, DetonationGateError, EmulatorControlError, AndroidSandboxError) as exc:
            return False, str(exc)
        packages = self._adb.read_packages_list(result.serial)
        self._registry.update(packages)
        self._pcap_collector = HostPcapCollector(result.pcap_path, self._correlator)
        self._pcap_collector.start(self._on_event)
        self._framework_collector = FrameworkAuditCollector(self._adb_bin, result.serial, self._registry)
        self._framework_collector.start(self._on_event)
        if result.capabilities and result.capabilities.ebpf_ready:
            self._ebpf_collector = EbpfAdbStreamCollector(
                self._adb_bin,
                result.serial,
                self._correlator,
                registry=self._registry,
            )
            self._ebpf_collector.start(self._on_event)
        with self._lock:
            self._capabilities = result.capabilities
            self._gates = result.gates
        return True, f"Android AVD {cfg.avd_name} started ({result.serial}, pid={result.pid})"

    def stop_sandbox(self) -> Tuple[bool, str]:
        self._stop_collectors()
        StopAndroidSandboxUseCase(self._runtime).execute()
        with self._lock:
            self._gates = None
        return True, "Android emulator stopped"

    def pause_sandbox(self) -> Tuple[bool, str]:
        try:
            self._runtime.pause()
            return True, ""
        except EmulatorControlError as exc:
            return False, str(exc)

    def resume_sandbox(self) -> Tuple[bool, str]:
        try:
            self._runtime.resume()
            return True, ""
        except EmulatorControlError as exc:
            return False, str(exc)

    def handle_list_snapshots(self) -> Tuple[int, Dict[str, object]]:
        with self._lock:
            avd_name = self._config.avd_name
        snaps = ListAndroidSnapshotsUseCase(self._runtime).execute(avd_name)
        return 200, serialize_snapshot_list(snaps)

    def handle_create_snapshot(self, tag: str) -> Tuple[int, Dict[str, object]]:
        try:
            created = CreateAndroidSnapshotUseCase(self._runtime).execute(tag)
        except SnapshotOperationError as exc:
            return 400 if "Invalid" in str(exc) else 409, {"error": str(exc)}
        return 200, {"status": "ok", "tag": created}

    def handle_restore_snapshot(self, tag: str) -> Tuple[int, Dict[str, object]]:
        try:
            restored = RestoreAndroidSnapshotUseCase(self._runtime).execute(tag)
        except SnapshotOperationError as exc:
            return 400 if "Invalid" in str(exc) else 409, {"error": str(exc)}
        return 200, {"status": "ok", "tag": restored}

    def handle_delete_snapshot(self, tag: str) -> Tuple[int, Dict[str, object]]:
        with self._lock:
            avd_name = self._config.avd_name
        try:
            deleted = DeleteAndroidSnapshotUseCase(self._runtime).execute(avd_name, tag)
        except SnapshotOperationError as exc:
            return 400 if "Invalid" in str(exc) else 404, {"error": str(exc)}
        return 200, {"status": "ok", "tag": deleted}

    def handle_inspect_apk_upload(self, filename: str, raw_bytes: bytes) -> Tuple[int, Dict[str, object]]:
        safe_name = os.path.basename((filename or "").strip())
        if not safe_name or not raw_bytes:
            return 400, {"error": "Missing APK file"}
        if len(raw_bytes) > MAX_APK_UPLOAD_BYTES:
            return 413, {"error": "APK exceeds maximum upload size"}
        target_path = os.path.join(self._apk_staging_dir, safe_name)
        try:
            with open(target_path, "wb") as fh:
                fh.write(raw_bytes)
            with self._lock:
                avd_abi = self._capabilities.abi if self._capabilities else "x86_64"
            profile = InspectApkStaticProfileUseCase(self._inspector).execute(target_path, avd_abi=avd_abi)
        except (OSError, ApkInspectionError) as exc:
            return 400, {"error": str(exc)}
        with self._lock:
            self._active_apk = profile
        self._registry.set_target_package(profile.package_name)
        return 200, serialize_apk_profile(profile)

    def handle_detonate_apk(self, body: Dict[str, object]) -> Tuple[int, Dict[str, object]]:
        with self._lock:
            profile = self._active_apk
            cfg = self._config
        if profile is None:
            return 400, {"error": "Upload and inspect an APK before detonating"}
        request = DetonationRequest(
            apk_profile=profile,
            auto_grant_permissions=bool(body.get("auto_grant_permissions", True)),
            launch_main_activity=bool(body.get("launch_main_activity", True)),
            explicit_component=str(body.get("explicit_component") or "").strip(),
            enable_frida_hooks=bool(body.get("enable_frida_hooks", cfg.frida_hooks_enabled)),
        )
        try:
            result = DetonateApkUseCase(self._runtime, self._adb, self._frida).execute(
                request,
                on_hook_event=self._on_event,
            )
        except EmulatorControlError as exc:
            return 409, {"error": str(exc)}
        except ApkInspectionError as exc:
            return 400, {"error": str(exc)}
        if result.uid is not None:
            self._registry.update({**self._registry.snapshot(), result.uid: result.package_name})
        self._registry.set_target_package(result.package_name)
        with self._lock:
            self._detonation = result
        return 200, serialize_detonation_result(result)

    def handle_input(self, body: Dict[str, object]) -> Tuple[int, Dict[str, object]]:
        action = str(body.get("action") or "").strip().lower()
        if not action:
            return 400, {"error": "action is required"}
        try:
            self._screen.dispatch_input(action, body)
        except (KeyError, TypeError, ValueError):
            return 400, {"error": "Invalid input parameters"}
        except EmulatorControlError as exc:
            return 409, {"error": str(exc)}
        return 200, {"status": "ok", "action": action}

    def handle_screen_png(self, force: bool = False) -> Tuple[int, bytes, str]:
        try:
            png = self._screen.capture_frame(force=force)
            return 200, png, ""
        except EmulatorControlError as exc:
            return 409, b"", str(exc)
