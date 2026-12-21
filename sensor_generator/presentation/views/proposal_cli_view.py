import argparse
import json
from dataclasses import asdict
from typing import Optional, Sequence

from sensor_generator.data.filesystem_store import FilesystemArtifactStore
from sensor_generator.data.template_generator import TemplateSensorProposalGenerator
from sensor_generator.domain.entities import (
    BenignReproducer,
    CoverageGapSpec,
    ExportProposalRequest,
    ExportReceipt,
    KERNEL_MODE_5_4,
    KERNEL_MODE_6_8_LSM,
    ProposalOutcome,
    SensorProposalRequest,
)
from sensor_generator.domain.use_cases import (
    ExportSensorProposalUseCase,
    GenerateSensorProposalUseCase,
    ValidateSensorProposalUseCase,
)
from sensor_generator.presentation.controllers.proposal_controller import SensorProposalController


def render_outcome_text(outcome: ProposalOutcome, receipt: Optional[ExportReceipt] = None) -> str:
    status = "VALID" if outcome.validation.is_valid else "INVALID"
    lines = [
        f"Sensor Proposal: {outcome.artifacts.sensor_name} ({outcome.artifacts.target_kernel_mode})",
        f"Validation: {status} (errors={len(outcome.validation.errors)}, warnings={len(outcome.validation.warnings)})",
    ]
    for issue in outcome.validation.issues:
        lines.append(f"  [{issue.severity.upper()}] {issue.artifact}/{issue.code}: {issue.message}")
    if receipt is not None:
        lines.append(f"Staged in: {receipt.staging_directory}")
        for key, path in sorted(receipt.written_files.items()):
            lines.append(f"  - {key}: {path}")
    return "\n".join(lines)


def render_outcome_json(outcome: ProposalOutcome, receipt: Optional[ExportReceipt] = None) -> str:
    payload = {
        "artifacts": asdict(outcome.artifacts),
        "validation": {
            "is_valid": outcome.validation.is_valid,
            "issues": [asdict(issue) for issue in outcome.validation.issues],
        },
        "receipt": asdict(receipt) if receipt is not None else None,
    }
    return json.dumps(payload, indent=2)


def build_default_controller() -> SensorProposalController:
    return SensorProposalController(
        generate_use_case=GenerateSensorProposalUseCase(TemplateSensorProposalGenerator()),
        validate_use_case=ValidateSensorProposalUseCase(),
        export_use_case=ExportSensorProposalUseCase(FilesystemArtifactStore()),
    )


def _parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="sensor-generator")
    parser.add_argument("--sensor-name", required=True)
    parser.add_argument("--event-name", required=True)
    parser.add_argument("--kind", required=True)
    parser.add_argument("--gap-description", required=True)
    parser.add_argument("--target-path", action="append", default=[])
    parser.add_argument("--target-syscall", action="append", default=[])
    parser.add_argument("--reproducer-description", required=True)
    parser.add_argument("--reproducer-cmd", action="append", required=True)
    parser.add_argument("--expected-target", required=True)
    parser.add_argument("--kernel-mode", choices=(KERNEL_MODE_5_4, KERNEL_MODE_6_8_LSM), default=KERNEL_MODE_5_4)
    parser.add_argument("--criticality", type=int, default=4)
    parser.add_argument("--staging-dir", default="")
    parser.add_argument("--approve", action="store_true")
    parser.add_argument("--json", action="store_true", dest="as_json")
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = _parse_args(argv)
    request = SensorProposalRequest(
        gap=CoverageGapSpec(
            sensor_name=args.sensor_name,
            event_name=args.event_name,
            kind=args.kind,
            gap_description=args.gap_description,
            target_paths=tuple(args.target_path),
            target_syscalls=tuple(args.target_syscall),
            base_criticality=args.criticality,
            target_kernel_mode=args.kernel_mode,
        ),
        reproducer=BenignReproducer(
            description=args.reproducer_description,
            commands=tuple(args.reproducer_cmd),
            expected_target=args.expected_target,
        ),
    )
    controller = build_default_controller()
    outcome = controller.generate_proposal(request)
    receipt = None
    if args.staging_dir:
        receipt = controller.export_proposal(
            ExportProposalRequest(
                artifacts=outcome.artifacts,
                staging_directory=args.staging_dir,
                human_approved=args.approve,
            )
        )
    output = render_outcome_json(outcome, receipt) if args.as_json else render_outcome_text(outcome, receipt)
    print(output)
    return 0 if outcome.validation.is_valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
