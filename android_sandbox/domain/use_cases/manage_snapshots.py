from typing import List

from android_sandbox.domain.entities import AndroidSnapshot, SNAPSHOT_TAG_PATTERN
from android_sandbox.domain.errors import SnapshotOperationError
from android_sandbox.domain.repositories import EmulatorRuntimeGateway


def _validate_tag(tag: str) -> str:
    cleaned = (tag or "").strip()
    if not cleaned or SNAPSHOT_TAG_PATTERN.match(cleaned) is None:
        raise SnapshotOperationError("Invalid snapshot tag: use 1-64 characters [A-Za-z0-9._-]")
    return cleaned


class ListAndroidSnapshotsUseCase:
    def __init__(self, runtime: EmulatorRuntimeGateway):
        self._runtime = runtime

    def execute(self, avd_name: str) -> List[AndroidSnapshot]:
        if not avd_name:
            return []
        return self._runtime.list_snapshots(avd_name)


class CreateAndroidSnapshotUseCase:
    def __init__(self, runtime: EmulatorRuntimeGateway):
        self._runtime = runtime

    def execute(self, tag: str) -> str:
        validated = _validate_tag(tag)
        if not self._runtime.is_running():
            raise SnapshotOperationError("Android emulator must be running to save a snapshot")
        self._runtime.create_snapshot(validated)
        return validated


class RestoreAndroidSnapshotUseCase:
    def __init__(self, runtime: EmulatorRuntimeGateway):
        self._runtime = runtime

    def execute(self, tag: str) -> str:
        validated = _validate_tag(tag)
        if not self._runtime.is_running():
            raise SnapshotOperationError("Android emulator must be running to load a snapshot live")
        self._runtime.restore_snapshot(validated)
        return validated


class DeleteAndroidSnapshotUseCase:
    def __init__(self, runtime: EmulatorRuntimeGateway):
        self._runtime = runtime

    def execute(self, avd_name: str, tag: str) -> str:
        validated = _validate_tag(tag)
        if not avd_name:
            raise SnapshotOperationError("avd_name is required to delete a snapshot")
        self._runtime.delete_snapshot(avd_name, validated)
        return validated
