from typing import List

from android_sandbox.domain.entities import AvdInfo
from android_sandbox.domain.repositories import EmulatorRuntimeGateway


class ListAvailableAvdsUseCase:
    def __init__(self, runtime: EmulatorRuntimeGateway):
        self._runtime = runtime

    def execute(self) -> List[AvdInfo]:
        return self._runtime.list_avds()
