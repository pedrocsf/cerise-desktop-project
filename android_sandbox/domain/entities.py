from dataclasses import dataclass, field
import re
from typing import Dict, Optional, Tuple

PLATFORM_LINUX = "linux"
PLATFORM_ANDROID = "android"
VALID_PLATFORMS: Tuple[str, ...] = (PLATFORM_LINUX, PLATFORM_ANDROID)

NETWORK_POLICY_ISOLATED = "isolated"
NETWORK_POLICY_SINKHOLE = "sinkhole"
NETWORK_POLICY_SETUP_INTERNET = "setup_internet"
VALID_NETWORK_POLICIES: Tuple[str, ...] = (
    NETWORK_POLICY_ISOLATED,
    NETWORK_POLICY_SINKHOLE,
    NETWORK_POLICY_SETUP_INTERNET,
)

PROVENANCE_KERNEL_EBPF = "kernel_ebpf"
PROVENANCE_HOST_NET = "host_net"
PROVENANCE_ANDROID_SYS = "android_sys"
PROVENANCE_STATIC_APK = "static_apk"
PROVENANCE_FRIDA_HOOK = "frida_hook"

ATTR_DIRECT_UID = "direct_uid"
ATTR_SNI_IP_MATCH = "sni_ip_match"
ATTR_DNS_IP_CORR = "dns_ip_corr"
ATTR_SYSTEM_AUDIT = "system_audit"
ATTR_API_HOOK = "api_hook"

ANDROID_APP_UID_MIN = 10000
ANDROID_SYSTEM_UID_MAP: Dict[int, str] = {
    0: "root",
    1000: "android.uid.system",
    1001: "android.uid.phone",
    1002: "android.uid.bluetooth",
    1010: "android.uid.wifi",
    1013: "media",
    1027: "nfc",
    1068: "secure_element",
    2000: "com.android.shell",
}

MIN_ANDROID_RAM_MB = 1024
MAX_ANDROID_RAM_MB = 16384
DEFAULT_ANDROID_RAM_MB = 4096
MIN_ANDROID_CPUS = 1
MAX_ANDROID_CPUS = 8
DEFAULT_ANDROID_CPUS = 4
DEFAULT_DNS_SINKHOLE_PORT = 5353
MAX_APK_UPLOAD_BYTES = 256 * 1024 * 1024

SNAPSHOT_TAG_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
AVD_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,96}$")
PACKAGE_NAME_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")

DANGEROUS_PERMISSIONS = frozenset({
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.RECEIVE_MMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.CALL_PHONE",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.WRITE_SETTINGS",
    "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
})


@dataclass(frozen=True)
class AndroidVmConfig:
    avd_name: str = ""
    ram_mb: int = DEFAULT_ANDROID_RAM_MB
    cpus: int = DEFAULT_ANDROID_CPUS
    detonation: bool = True
    restore_snapshot: str = ""
    network_policy: str = NETWORK_POLICY_ISOLATED
    frida_hooks_enabled: bool = False
    custom_kernel_path: str = ""
    dns_sinkhole_port: int = DEFAULT_DNS_SINKHOLE_PORT

    def validate(self) -> Tuple[str, ...]:
        errors = []
        if self.avd_name and AVD_NAME_PATTERN.match(self.avd_name) is None:
            errors.append("invalid avd_name format")
        if not (MIN_ANDROID_RAM_MB <= self.ram_mb <= MAX_ANDROID_RAM_MB):
            errors.append(f"ram_mb must be between {MIN_ANDROID_RAM_MB} and {MAX_ANDROID_RAM_MB}")
        if not (MIN_ANDROID_CPUS <= self.cpus <= MAX_ANDROID_CPUS):
            errors.append(f"cpus must be between {MIN_ANDROID_CPUS} and {MAX_ANDROID_CPUS}")
        if self.network_policy not in VALID_NETWORK_POLICIES:
            errors.append(f"network_policy must be one of {', '.join(VALID_NETWORK_POLICIES)}")
        if self.restore_snapshot and SNAPSHOT_TAG_PATTERN.match(self.restore_snapshot) is None:
            errors.append("invalid restore_snapshot tag")
        if self.detonation and self.network_policy == NETWORK_POLICY_SETUP_INTERNET:
            errors.append("detonation mode cannot run with setup_internet network policy")
        return tuple(errors)

    def to_dict(self) -> Dict[str, object]:
        return {
            "avd_name": self.avd_name,
            "ram_mb": self.ram_mb,
            "cpus": self.cpus,
            "detonation": self.detonation,
            "restore_snapshot": self.restore_snapshot,
            "network_policy": self.network_policy,
            "frida_hooks_enabled": self.frida_hooks_enabled,
            "custom_kernel_path": self.custom_kernel_path,
            "dns_sinkhole_port": self.dns_sinkhole_port,
        }


@dataclass(frozen=True)
class AvdInfo:
    name: str
    api_level: Optional[int] = None
    abi: str = "unknown"
    target: str = ""
    is_userdebug: Optional[bool] = None
    path: str = ""
    warnings: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "api_level": self.api_level,
            "abi": self.abi,
            "target": self.target,
            "is_userdebug": self.is_userdebug,
            "path": self.path,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class AndroidKernelCapabilities:
    kernel_release: str
    has_bpf_syscall: bool
    has_kprobes: bool
    has_tracepoints: bool
    has_btf: bool
    has_binder_ipc: bool
    has_bpf_lsm: bool
    is_rootable: bool
    abi: str = "x86_64"
    warnings: Tuple[str, ...] = ()

    @property
    def missing_requirements(self) -> Tuple[str, ...]:
        missing = []
        if not self.has_bpf_syscall:
            missing.append("CONFIG_BPF_SYSCALL")
        if not self.has_kprobes:
            missing.append("CONFIG_KPROBES")
        if not self.has_tracepoints:
            missing.append("CONFIG_TRACEPOINTS")
        if not self.has_btf:
            missing.append("CONFIG_DEBUG_INFO_BTF")
        if not self.has_binder_ipc:
            missing.append("CONFIG_ANDROID_BINDER_IPC")
        if not self.is_rootable:
            missing.append("userdebug_root")
        return tuple(missing)

    @property
    def ebpf_ready(self) -> bool:
        return len(self.missing_requirements) == 0

    def to_dict(self) -> Dict[str, object]:
        return {
            "kernel_release": self.kernel_release,
            "has_bpf_syscall": self.has_bpf_syscall,
            "has_kprobes": self.has_kprobes,
            "has_tracepoints": self.has_tracepoints,
            "has_btf": self.has_btf,
            "has_binder_ipc": self.has_binder_ipc,
            "has_bpf_lsm": self.has_bpf_lsm,
            "is_rootable": self.is_rootable,
            "abi": self.abi,
            "ebpf_ready": self.ebpf_ready,
            "missing_requirements": list(self.missing_requirements),
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class DetonationGateReport:
    read_only_disk: bool
    no_snapshot_save: bool
    network_isolated: bool
    host_loopback_blocked: bool
    ebpf_loaded: bool
    frida_enabled: bool
    warnings: Tuple[str, ...] = ()

    @property
    def isolation_passed(self) -> bool:
        return (
            self.read_only_disk
            and self.no_snapshot_save
            and self.network_isolated
            and self.host_loopback_blocked
        )

    def to_dict(self) -> Dict[str, object]:
        return {
            "read_only_disk": self.read_only_disk,
            "no_snapshot_save": self.no_snapshot_save,
            "network_isolated": self.network_isolated,
            "host_loopback_blocked": self.host_loopback_blocked,
            "ebpf_loaded": self.ebpf_loaded,
            "frida_enabled": self.frida_enabled,
            "isolation_passed": self.isolation_passed,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class ApkComponentSummary:
    activities: Tuple[str, ...] = ()
    services: Tuple[str, ...] = ()
    receivers: Tuple[str, ...] = ()
    providers: Tuple[str, ...] = ()
    accessibility_services: Tuple[str, ...] = ()
    device_admin_receivers: Tuple[str, ...] = ()
    boot_receivers: Tuple[str, ...] = ()
    main_activity: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "activities": list(self.activities),
            "services": list(self.services),
            "receivers": list(self.receivers),
            "providers": list(self.providers),
            "accessibility_services": list(self.accessibility_services),
            "device_admin_receivers": list(self.device_admin_receivers),
            "boot_receivers": list(self.boot_receivers),
            "main_activity": self.main_activity,
        }


@dataclass(frozen=True)
class ApkStaticProfile:
    filename: str
    sha256: str
    size_bytes: int
    package_name: str
    version_name: str = ""
    version_code: str = ""
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    permissions: Tuple[str, ...] = ()
    dangerous_permissions: Tuple[str, ...] = ()
    native_abis: Tuple[str, ...] = ()
    components: ApkComponentSummary = field(default_factory=ApkComponentSummary)
    signing_cert_sha256: str = ""
    signing_cert_subject: str = ""
    uses_cleartext_traffic: bool = False
    debuggable: bool = False
    abi_warnings: Tuple[str, ...] = ()
    stored_path: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "filename": self.filename,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "package_name": self.package_name,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "permissions": list(self.permissions),
            "dangerous_permissions": list(self.dangerous_permissions),
            "native_abis": list(self.native_abis),
            "components": self.components.to_dict(),
            "signing_cert_sha256": self.signing_cert_sha256,
            "signing_cert_subject": self.signing_cert_subject,
            "uses_cleartext_traffic": self.uses_cleartext_traffic,
            "debuggable": self.debuggable,
            "abi_warnings": list(self.abi_warnings),
        }


@dataclass(frozen=True)
class DetonationRequest:
    apk_profile: ApkStaticProfile
    auto_grant_permissions: bool = True
    launch_main_activity: bool = True
    explicit_component: str = ""
    enable_frida_hooks: bool = False


@dataclass(frozen=True)
class DetonationResult:
    package_name: str
    uid: Optional[int]
    sha256: str
    t0_timestamp: float
    launched_component: str = ""
    granted_permissions: Tuple[str, ...] = ()
    frida_attached: bool = False

    def to_dict(self) -> Dict[str, object]:
        return {
            "package_name": self.package_name,
            "uid": self.uid,
            "sha256": self.sha256,
            "t0_timestamp": self.t0_timestamp,
            "launched_component": self.launched_component,
            "granted_permissions": list(self.granted_permissions),
            "frida_attached": self.frida_attached,
        }


@dataclass(frozen=True)
class AndroidSnapshot:
    tag: str
    created_at: str = ""
    size_bytes: int = 0

    def to_dict(self) -> Dict[str, object]:
        return {
            "tag": self.tag,
            "date": self.created_at,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class UidIdentity:
    uid: int
    package_name: str
    data_dir: str = ""
    debuggable: bool = False
    is_target: bool = False


@dataclass(frozen=True)
class AndroidTelemetryRecord:
    timestamp_utc: str
    source: str
    sensor: str
    kind: str
    provenance: str
    attribution: str = ""
    uid: Optional[int] = None
    package_name: str = ""
    pid: Optional[int] = None
    ppid: Optional[int] = None
    comm: str = ""
    target: str = ""
    flags: Tuple[str, ...] = ()
    detail: str = ""
    dst_ip: str = ""
    dst_port: Optional[int] = None
    src_port: Optional[int] = None
    protocol: str = ""
    is_target_app: bool = False
