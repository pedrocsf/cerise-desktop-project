from android_sandbox.domain.repositories import EmulatorRuntimeGateway


class StopAndroidSandboxUseCase:
    def __init__(self, runtime: EmulatorRuntimeGateway):
        self._runtime = runtime

    def execute(self) -> None:
        self._runtime.stop()
