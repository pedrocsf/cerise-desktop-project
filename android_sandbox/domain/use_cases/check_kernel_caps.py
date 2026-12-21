from android_sandbox.domain.entities import AndroidKernelCapabilities
from android_sandbox.domain.errors import EmulatorControlError
from android_sandbox.domain.repositories import AdbControlGateway, EmulatorRuntimeGateway


class CheckAndroidKernelCapabilitiesUseCase:
    def __init__(self, runtime: EmulatorRuntimeGateway, adb: AdbControlGateway):
        self._runtime = runtime
        self._adb = adb

    def execute(self) -> AndroidKernelCapabilities:
        serial = self._runtime.get_serial()
        if not serial or not self._runtime.is_running():
            raise EmulatorControlError("Android emulator is not running")
        return self._adb.inspect_kernel_capabilities(serial)
