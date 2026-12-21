from abc import ABC, abstractmethod
from typing import Dict

from sensor_generator.domain.entities import (
    GeneratedSensorArtifacts,
    SensorProposalRequest,
    ValidationReport,
)


class SensorProposalGenerator(ABC):
    @abstractmethod
    def generate(self, request: SensorProposalRequest) -> GeneratedSensorArtifacts:
        raise NotImplementedError


class ArtifactStore(ABC):
    @abstractmethod
    def save_staged_artifacts(
        self,
        artifacts: GeneratedSensorArtifacts,
        validation: ValidationReport,
        staging_directory: str,
    ) -> Dict[str, str]:
        raise NotImplementedError
