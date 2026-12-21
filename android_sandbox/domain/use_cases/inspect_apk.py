import os

from android_sandbox.domain.entities import ApkStaticProfile, MAX_APK_UPLOAD_BYTES
from android_sandbox.domain.errors import ApkInspectionError
from android_sandbox.domain.repositories import ApkInspectorGateway


class InspectApkStaticProfileUseCase:
    def __init__(self, inspector: ApkInspectorGateway):
        self._inspector = inspector

    def execute(self, apk_path: str, avd_abi: str = "x86_64") -> ApkStaticProfile:
        if not apk_path or not os.path.isfile(apk_path):
            raise ApkInspectionError("APK file does not exist")
        size = os.path.getsize(apk_path)
        if size <= 0:
            raise ApkInspectionError("APK file is empty")
        if size > MAX_APK_UPLOAD_BYTES:
            raise ApkInspectionError("APK exceeds maximum allowed upload size")
        return self._inspector.inspect(apk_path, avd_abi)
