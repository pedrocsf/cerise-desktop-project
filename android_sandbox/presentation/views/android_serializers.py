from typing import Dict, List, Optional

from android_sandbox.domain.entities import (
    AndroidKernelCapabilities,
    AndroidSnapshot,
    AndroidVmConfig,
    ApkStaticProfile,
    AvdInfo,
    DetonationGateReport,
    DetonationResult,
)


def serialize_avd_list(avds: List[AvdInfo]) -> Dict[str, object]:
    return {"avds": [avd.to_dict() for avd in avds]}


def serialize_snapshot_list(snapshots: List[AndroidSnapshot]) -> Dict[str, object]:
    return {"snapshots": [snap.to_dict() for snap in snapshots]}


def serialize_apk_profile(profile: ApkStaticProfile) -> Dict[str, object]:
    return {"status": "ok", "apk": profile.to_dict()}


def serialize_detonation_result(result: DetonationResult) -> Dict[str, object]:
    return {"status": "ok", "detonation": result.to_dict()}


def serialize_android_status(
    config: AndroidVmConfig,
    running: bool,
    capabilities: Optional[AndroidKernelCapabilities],
    gates: Optional[DetonationGateReport],
    active_apk: Optional[ApkStaticProfile],
    detonation: Optional[DetonationResult],
    collectors: Dict[str, bool],
) -> Dict[str, object]:
    return {
        "running": running,
        "config": config.to_dict(),
        "capabilities": capabilities.to_dict() if capabilities is not None else None,
        "gates": gates.to_dict() if gates is not None else None,
        "active_apk": active_apk.to_dict() if active_apk is not None else None,
        "detonation": detonation.to_dict() if detonation is not None else None,
        "collectors": dict(collectors),
    }
