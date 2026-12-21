import os
import tempfile
import unittest

from android_sandbox.domain.entities import (
    ATTR_DIRECT_UID,
    ATTR_DNS_IP_CORR,
    ATTR_SNI_IP_MATCH,
    AndroidKernelCapabilities,
    AndroidSnapshot,
    AndroidVmConfig,
    ApkComponentSummary,
    ApkStaticProfile,
    AvdInfo,
    DetonationRequest,
    NETWORK_POLICY_ISOLATED,
    NETWORK_POLICY_SETUP_INTERNET,
)
from android_sandbox.domain.errors import (
    ApkInspectionError,
    AvdNotFoundError,
    DetonationGateError,
    EmulatorControlError,
    SnapshotOperationError,
)
from android_sandbox.domain.use_cases.check_kernel_caps import CheckAndroidKernelCapabilitiesUseCase
from android_sandbox.domain.use_cases.collect_telemetry import (
    CorrelateAndroidTelemetryUseCase,
    NetworkCorrelationQuery,
    NetworkUidObservation,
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


class FakeRuntimeGateway:
    def __init__(self, avds=None):
        self.avds = avds if avds is not None else [AvdInfo(name="maltrace_api35", api_level=35, abi="x86_64", is_userdebug=True)]
        self.running = False
        self.pid = None
        self.serial = None
        self.started_config = None
        self.snapshots = [AndroidSnapshot(tag="clean-v1", created_at="2026-12-11 12:00:00", size_bytes=1024)]
        self.stopped_calls = 0

    def list_avds(self):
        return list(self.avds)

    def start(self, config):
        self.started_config = config
        self.running = True
        self.pid = 4242
        self.serial = "emulator-5554"
        return self.pid, self.serial, "/tmp/fake.pcap"

    def stop(self):
        self.running = False
        self.pid = None
        self.serial = None
        self.stopped_calls += 1

    def pause(self):
        return None

    def resume(self):
        return None

    def is_running(self):
        return self.running

    def get_pid(self):
        return self.pid

    def get_serial(self):
        return self.serial

    def list_snapshots(self, avd_name):
        return list(self.snapshots)

    def create_snapshot(self, tag):
        self.snapshots.append(AndroidSnapshot(tag=tag))

    def restore_snapshot(self, tag):
        return None

    def delete_snapshot(self, avd_name, tag):
        self.snapshots = [s for s in self.snapshots if s.tag != tag]


class FakeAdbGateway:
    def __init__(self, isolated=True, rootable=True):
        self.isolated = isolated
        self.rootable = rootable
        self.installed = []
        self.launched = []
        self.packages = {10142: "com.example.sample"}

    def wait_for_boot(self, serial, timeout_seconds):
        return None

    def inspect_kernel_capabilities(self, serial):
        return AndroidKernelCapabilities(
            kernel_release="6.12.69-android16",
            has_bpf_syscall=True,
            has_kprobes=True,
            has_tracepoints=True,
            has_btf=True,
            has_binder_ipc=True,
            has_bpf_lsm=True,
            is_rootable=self.rootable,
            abi="x86_64",
        )

    def verify_isolation(self, serial):
        return self.isolated

    def read_packages_list(self, serial):
        return dict(self.packages)

    def install_apk(self, serial, apk_path, auto_grant):
        self.installed.append((serial, apk_path, auto_grant))

    def launch_component(self, serial, package_name, component):
        target = f"{package_name}/{component}" if component else package_name
        self.launched.append((serial, target))
        return target

    def send_keyevent(self, serial, keycode):
        return None

    def send_tap(self, serial, x, y):
        return None

    def send_swipe(self, serial, coords, duration_ms=220):
        return None

    def send_text(self, serial, text):
        return None

    def capture_screenshot(self, serial):
        return b""


class FakeFridaGateway:
    def __init__(self):
        self.attached_pkg = None

    def attach(self, serial, package_name, on_event):
        self.attached_pkg = package_name

    def detach(self):
        self.attached_pkg = None

    def is_attached(self):
        return self.attached_pkg is not None


class FakeApkInspector:
    def inspect(self, apk_path, avd_abi):
        return ApkStaticProfile(
            filename=os.path.basename(apk_path),
            sha256="a" * 64,
            size_bytes=os.path.getsize(apk_path),
            package_name="com.example.sample",
            dangerous_permissions=("android.permission.READ_SMS",),
            components=ApkComponentSummary(main_activity=".MainActivity"),
            stored_path=apk_path,
        )


class AndroidDomainTests(unittest.TestCase):
    def test_config_rejects_detonation_with_internet(self):
        cfg = AndroidVmConfig(
            avd_name="maltrace_api35",
            detonation=True,
            network_policy=NETWORK_POLICY_SETUP_INTERNET,
        )
        errors = cfg.validate()
        self.assertTrue(any("setup_internet" in err for err in errors))

    def test_start_sandbox_passes_gates_and_checks_ebpf(self):
        runtime = FakeRuntimeGateway()
        adb = FakeAdbGateway(isolated=True, rootable=True)
        use_case = StartAndroidSandboxUseCase(runtime, adb)
        result = use_case.execute(AndroidVmConfig(avd_name="maltrace_api35", detonation=True))
        self.assertEqual(result.pid, 4242)
        self.assertEqual(result.serial, "emulator-5554")
        self.assertTrue(result.gates.isolation_passed)
        self.assertTrue(result.gates.ebpf_loaded)
        self.assertTrue(result.capabilities.ebpf_ready)

    def test_start_sandbox_aborts_when_isolation_gate_fails(self):
        runtime = FakeRuntimeGateway()
        adb = FakeAdbGateway(isolated=False, rootable=True)
        use_case = StartAndroidSandboxUseCase(runtime, adb)
        with self.assertRaises(DetonationGateError):
            use_case.execute(AndroidVmConfig(avd_name="maltrace_api35", detonation=True, network_policy=NETWORK_POLICY_ISOLATED))
        self.assertFalse(runtime.is_running())
        self.assertEqual(runtime.stopped_calls, 1)

    def test_start_sandbox_reports_non_rootable_warning_without_crashing(self):
        runtime = FakeRuntimeGateway()
        adb = FakeAdbGateway(isolated=True, rootable=False)
        result = StartAndroidSandboxUseCase(runtime, adb).execute(AndroidVmConfig(avd_name="maltrace_api35"))
        self.assertFalse(result.capabilities.ebpf_ready)
        self.assertIn("userdebug_root", result.capabilities.missing_requirements)
        self.assertTrue(result.gates.warnings)

    def test_start_sandbox_rejects_unknown_avd(self):
        runtime = FakeRuntimeGateway()
        adb = FakeAdbGateway()
        with self.assertRaises(AvdNotFoundError):
            StartAndroidSandboxUseCase(runtime, adb).execute(AndroidVmConfig(avd_name="missing_avd"))

    def test_list_avds_and_stop_and_kernel_caps_when_stopped(self):
        runtime = FakeRuntimeGateway()
        adb = FakeAdbGateway()
        self.assertEqual(len(ListAvailableAvdsUseCase(runtime).execute()), 1)
        with self.assertRaises(EmulatorControlError):
            CheckAndroidKernelCapabilitiesUseCase(runtime, adb).execute()
        StopAndroidSandboxUseCase(runtime).execute()
        self.assertEqual(runtime.stopped_calls, 1)

    def test_snapshot_validation_and_operations(self):
        runtime = FakeRuntimeGateway()
        with self.assertRaises(SnapshotOperationError):
            CreateAndroidSnapshotUseCase(runtime).execute("bad tag!")
        with self.assertRaises(SnapshotOperationError):
            CreateAndroidSnapshotUseCase(runtime).execute("clean-v2")
        runtime.start(AndroidVmConfig(avd_name="maltrace_api35"))
        CreateAndroidSnapshotUseCase(runtime).execute("clean-v2")
        tags = [s.tag for s in ListAndroidSnapshotsUseCase(runtime).execute("maltrace_api35")]
        self.assertIn("clean-v2", tags)
        RestoreAndroidSnapshotUseCase(runtime).execute("clean-v2")
        DeleteAndroidSnapshotUseCase(runtime).execute("maltrace_api35", "clean-v2")
        tags_after = [s.tag for s in ListAndroidSnapshotsUseCase(runtime).execute("maltrace_api35")]
        self.assertNotIn("clean-v2", tags_after)

    def test_inspect_apk_and_detonate_with_opt_in_frida(self):
        runtime = FakeRuntimeGateway()
        adb = FakeAdbGateway()
        frida = FakeFridaGateway()
        runtime.start(AndroidVmConfig(avd_name="maltrace_api35"))
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tmp:
            tmp.write(b"PK\x03\x04fakeapk")
            tmp_path = tmp.name
        try:
            profile = InspectApkStaticProfileUseCase(FakeApkInspector()).execute(tmp_path)
            result = DetonateApkUseCase(runtime, adb, frida).execute(
                DetonationRequest(apk_profile=profile, enable_frida_hooks=True),
                on_hook_event=lambda src, line: None,
            )
            self.assertEqual(result.package_name, "com.example.sample")
            self.assertEqual(result.uid, 10142)
            self.assertTrue(result.frida_attached)
            self.assertEqual(frida.attached_pkg, "com.example.sample")
            self.assertEqual(result.launched_component, "com.example.sample/.MainActivity")
        finally:
            os.unlink(tmp_path)

    def test_inspect_apk_missing_file_raises(self):
        with self.assertRaises(ApkInspectionError):
            InspectApkStaticProfileUseCase(FakeApkInspector()).execute("/nonexistent/sample.apk")

    def test_uid_registry_and_network_correlation(self):
        registry = UidPackageRegistry()
        registry.update({10142: "com.evil.banker"})
        registry.set_target_package("com.evil.banker")
        pkg, is_target = registry.resolve(10142)
        self.assertEqual(pkg, "com.evil.banker")
        self.assertTrue(is_target)
        sys_pkg, sys_target = registry.resolve(1000)
        self.assertEqual(sys_pkg, "android.uid.system")
        self.assertFalse(sys_target)

        correlator = CorrelateAndroidTelemetryUseCase(registry)
        correlator.record_dns_resolution("c2.malicious.example", "185.220.101.47", now=100.0)
        correlator.record_kernel_connection(
            NetworkUidObservation(uid=10142, pid=3301, dst_ip="185.220.101.47", dst_port=443, timestamp=101.0)
        )
        sni_match = correlator.execute(
            NetworkCorrelationQuery(dst_ip="185.220.101.47", dst_port=443, sni="c2.malicious.example", timestamp=102.0)
        )
        self.assertEqual(sni_match.uid, 10142)
        self.assertEqual(sni_match.package_name, "com.evil.banker")
        self.assertEqual(sni_match.attribution, ATTR_SNI_IP_MATCH)
        self.assertTrue(sni_match.is_target)

        dns_match = correlator.execute(
            NetworkCorrelationQuery(dst_ip="185.220.101.47", dst_port=443, sni="", timestamp=102.0)
        )
        self.assertEqual(dns_match.domain, "c2.malicious.example")
        self.assertEqual(dns_match.attribution, ATTR_DNS_IP_CORR)

        direct_only = correlator.execute(
            NetworkCorrelationQuery(dst_ip="198.51.100.9", dst_port=8443, timestamp=102.0)
        )
        correlator.record_kernel_connection(
            NetworkUidObservation(uid=10142, pid=3301, dst_ip="198.51.100.9", dst_port=8443, timestamp=102.0)
        )
        direct_matched = correlator.execute(
            NetworkCorrelationQuery(dst_ip="198.51.100.9", dst_port=8443, timestamp=102.5)
        )
        self.assertEqual(direct_only.uid, None)
        self.assertEqual(direct_matched.attribution, ATTR_DIRECT_UID)


if __name__ == "__main__":
    unittest.main()
