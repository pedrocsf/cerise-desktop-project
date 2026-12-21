from sensor_generator.domain.entities import (
    ExportProposalRequest,
    ExportReceipt,
    GeneratedSensorArtifacts,
    ProposalOutcome,
    SensorProposalRequest,
    ValidationReport,
)
from sensor_generator.domain.use_cases import (
    ExportSensorProposalUseCase,
    GenerateSensorProposalUseCase,
    ValidateSensorProposalUseCase,
)


class SensorProposalController:
    def __init__(
        self,
        generate_use_case: GenerateSensorProposalUseCase,
        validate_use_case: ValidateSensorProposalUseCase,
        export_use_case: ExportSensorProposalUseCase,
    ):
        self._generate_use_case = generate_use_case
        self._validate_use_case = validate_use_case
        self._export_use_case = export_use_case

    def generate_proposal(self, request: SensorProposalRequest) -> ProposalOutcome:
        return self._generate_use_case.execute(request)

    def validate_proposal(self, artifacts: GeneratedSensorArtifacts) -> ValidationReport:
        return self._validate_use_case.execute(artifacts)

    def export_proposal(self, request: ExportProposalRequest) -> ExportReceipt:
        return self._export_use_case.execute(request)
