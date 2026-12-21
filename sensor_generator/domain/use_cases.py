from sensor_generator.domain.entities import (
    ExportProposalRequest,
    ExportReceipt,
    GeneratedSensorArtifacts,
    ProposalOutcome,
    SensorProposalRequest,
    ValidationReport,
)
from sensor_generator.domain.repositories import ArtifactStore, SensorProposalGenerator
from sensor_generator.domain.validators import validate_artifacts, validate_proposal_request


class InvalidProposalRequestError(ValueError):
    def __init__(self, report: ValidationReport):
        self.report = report
        messages = "; ".join(issue.message for issue in report.errors)
        super().__init__(f"Invalid sensor proposal request: {messages}")


class ApprovalRequiredError(PermissionError):
    pass


class InvalidArtifactsError(ValueError):
    def __init__(self, report: ValidationReport):
        self.report = report
        messages = "; ".join(issue.message for issue in report.errors)
        super().__init__(f"Sensor artifacts failed validation: {messages}")


class GenerateSensorProposalUseCase:
    def __init__(self, generator: SensorProposalGenerator):
        self._generator = generator

    def execute(self, request: SensorProposalRequest) -> ProposalOutcome:
        request_report = validate_proposal_request(request)
        if not request_report.is_valid:
            raise InvalidProposalRequestError(request_report)
        artifacts = self._generator.generate(request)
        validation = validate_artifacts(artifacts)
        return ProposalOutcome(artifacts=artifacts, validation=validation)


class ValidateSensorProposalUseCase:
    def execute(self, artifacts: GeneratedSensorArtifacts) -> ValidationReport:
        return validate_artifacts(artifacts)


class ExportSensorProposalUseCase:
    def __init__(self, store: ArtifactStore):
        self._store = store

    def execute(self, request: ExportProposalRequest) -> ExportReceipt:
        if not request.human_approved:
            raise ApprovalRequiredError("Human approval is required before exporting sensor artifacts.")
        validation = validate_artifacts(request.artifacts)
        if not validation.is_valid:
            raise InvalidArtifactsError(validation)
        written = self._store.save_staged_artifacts(
            artifacts=request.artifacts,
            validation=validation,
            staging_directory=request.staging_directory,
        )
        return ExportReceipt(
            sensor_name=request.artifacts.sensor_name,
            staging_directory=request.staging_directory,
            written_files=written,
        )
