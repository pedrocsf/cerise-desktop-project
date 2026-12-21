from dataclasses import dataclass, field
from typing import Dict, Optional, Tuple

KERNEL_MODE_5_4 = "kernel_5_4"
KERNEL_MODE_6_8_LSM = "kernel_6_8_lsm"
VALID_KERNEL_MODES = frozenset({KERNEL_MODE_5_4, KERNEL_MODE_6_8_LSM})

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"


@dataclass(frozen=True)
class BenignReproducer:
    description: str
    commands: Tuple[str, ...]
    expected_target: str


@dataclass(frozen=True)
class CoverageGapSpec:
    sensor_name: str
    event_name: str
    kind: str
    gap_description: str
    target_paths: Tuple[str, ...] = ()
    target_syscalls: Tuple[str, ...] = ()
    base_criticality: int = 4
    is_severe: bool = True
    target_kernel_mode: str = KERNEL_MODE_5_4


@dataclass(frozen=True)
class SensorProposalRequest:
    gap: CoverageGapSpec
    reproducer: BenignReproducer
    analyst_id: str = "analyst"


@dataclass(frozen=True)
class ParserSpec:
    event_name: str
    sensor_name: str
    kind: str
    comm_key: str = "c"
    pid_key: str = "p"
    ppid_key: Optional[str] = "pp"
    uid_key: str = "u"
    target_key: Optional[str] = "f"
    is_severe: bool = True
    sample_event_line: str = ""
    batch_digest_snippet: str = ""


@dataclass(frozen=True)
class GeneratedSensorArtifacts:
    sensor_name: str
    target_kernel_mode: str
    bpftrace_script: str
    rag_fact_sheet: str
    parser_spec: ParserSpec
    reproducer_commands: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ValidationIssue:
    severity: str
    artifact: str
    code: str
    message: str


@dataclass(frozen=True)
class ValidationReport:
    is_valid: bool
    issues: Tuple[ValidationIssue, ...] = ()

    @property
    def errors(self) -> Tuple[ValidationIssue, ...]:
        return tuple(issue for issue in self.issues if issue.severity == SEVERITY_ERROR)

    @property
    def warnings(self) -> Tuple[ValidationIssue, ...]:
        return tuple(issue for issue in self.issues if issue.severity == SEVERITY_WARNING)


@dataclass(frozen=True)
class ProposalOutcome:
    artifacts: GeneratedSensorArtifacts
    validation: ValidationReport


@dataclass(frozen=True)
class ExportProposalRequest:
    artifacts: GeneratedSensorArtifacts
    staging_directory: str
    human_approved: bool = False


@dataclass(frozen=True)
class ExportReceipt:
    sensor_name: str
    staging_directory: str
    written_files: Dict[str, str] = field(default_factory=dict)
