import time
from typing import Optional

from android_sandbox.domain.entities import DetonationRequest, DetonationResult
from android_sandbox.domain.errors import ApkInspectionError, EmulatorControlError
from android_sandbox.domain.repositories import (
    AdbControlGateway,
    EmulatorRuntimeGateway,
    EventCallback,
    FridaHookGateway,
)


class DetonateApkUseCase:
    def __init__(
        self,
        runtime: EmulatorRuntimeGateway,
        adb: AdbControlGateway,
        frida: Optional[FridaHookGateway] = None,
    ):
        self._runtime = runtime
        self._adb = adb
        self._frida = frida

    def execute(self, request: DetonationRequest, on_hook_event: Optional[EventCallback] = None) -> DetonationResult:
        serial = self._runtime.get_serial()
        if not serial or not self._runtime.is_running():
            raise EmulatorControlError("Android emulator must be running before detonating an APK")
        profile = request.apk_profile
        if not profile.stored_path:
            raise ApkInspectionError("APK has no stored path ready for installation")
        self._adb.install_apk(serial, profile.stored_path, request.auto_grant_permissions)
        packages = self._adb.read_packages_list(serial)
        app_uid = _find_uid_for_package(packages, profile.package_name)
        frida_attached = False
        if request.enable_frida_hooks and self._frida is not None and on_hook_event is not None:
            self._frida.attach(serial, profile.package_name, on_hook_event)
            frida_attached = True
        t0 = time.time()
        launched = ""
        if request.launch_main_activity or request.explicit_component:
            target_component = request.explicit_component or profile.components.main_activity
            launched = self._adb.launch_component(serial, profile.package_name, target_component)
        granted = profile.dangerous_permissions if request.auto_grant_permissions else ()
        return DetonationResult(
            package_name=profile.package_name,
            uid=app_uid,
            sha256=profile.sha256,
            t0_timestamp=t0,
            launched_component=launched,
            granted_permissions=granted,
            frida_attached=frida_attached,
        )


def _find_uid_for_package(packages: dict, package_name: str) -> Optional[int]:
    for uid, pkg in packages.items():
        if pkg == package_name:
            return uid
    return None
