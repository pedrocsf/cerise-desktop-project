class AndroidSandboxError(Exception):
    pass


class AvdNotFoundError(AndroidSandboxError):
    pass


class KernelCapabilityError(AndroidSandboxError):
    pass


class DetonationGateError(AndroidSandboxError):
    pass


class ApkInspectionError(AndroidSandboxError):
    pass


class TelemetryAuthError(AndroidSandboxError):
    pass


class EmulatorControlError(AndroidSandboxError):
    pass


class SnapshotOperationError(AndroidSandboxError):
    pass
