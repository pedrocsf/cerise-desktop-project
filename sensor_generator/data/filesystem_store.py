import json
import os
from dataclasses import asdict
from typing import Dict

from sensor_generator.domain.entities import GeneratedSensorArtifacts, ValidationReport
from sensor_generator.domain.repositories import ArtifactStore
from sensor_generator.domain.validators import SENSOR_NAME_PATTERN


class UnsafeStagingPathError(ValueError):
    pass


def _safe_child_path(root_directory: str, filename: str) -> str:
    if "/" in filename or "\\" in filename or ".." in filename:
        raise UnsafeStagingPathError(f"Unsafe artifact filename: {filename!r}")
    root_real = os.path.realpath(root_directory)
    candidate = os.path.realpath(os.path.join(root_real, filename))
    if os.path.dirname(candidate) != root_real:
        raise UnsafeStagingPathError(f"Artifact path escapes staging directory: {candidate!r}")
    return candidate


class FilesystemArtifactStore(ArtifactStore):
    def save_staged_artifacts(
        self,
        artifacts: GeneratedSensorArtifacts,
        validation: ValidationReport,
        staging_directory: str,
    ) -> Dict[str, str]:
        if not SENSOR_NAME_PATTERN.match(artifacts.sensor_name):
            raise UnsafeStagingPathError(f"Invalid sensor name for staging: {artifacts.sensor_name!r}")

        os.makedirs(staging_directory, exist_ok=True)
        name = artifacts.sensor_name
        files_to_write = {
            "bpftrace": (f"{name}.bt", artifacts.bpftrace_script),
            "rag_fact_sheet": (f"{name}.md", artifacts.rag_fact_sheet),
            "parser_spec": (f"{name}_parser_spec.json", json.dumps(asdict(artifacts.parser_spec), indent=2) + "\n"),
            "validation_report": (
                f"{name}_validation.json",
                json.dumps(
                    {
                        "is_valid": validation.is_valid,
                        "issues": [asdict(issue) for issue in validation.issues],
                    },
                    indent=2,
                )
                + "\n",
            ),
        }

        written: Dict[str, str] = {}
        for key, (filename, content) in files_to_write.items():
            target_path = _safe_child_path(staging_directory, filename)
            with open(target_path, "w", encoding="utf-8") as handle:
                handle.write(content)
            written[key] = target_path
        return written
