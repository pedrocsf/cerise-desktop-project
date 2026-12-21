import json
from typing import Tuple

from sensor_generator.domain.entities import (
    CoverageGapSpec,
    GeneratedSensorArtifacts,
    KERNEL_MODE_6_8_LSM,
    ParserSpec,
    SensorProposalRequest,
)
from sensor_generator.domain.repositories import SensorProposalGenerator

CRITICALITY_LABELS = {
    1: "1 (Informational)",
    2: "2 (Low)",
    3: "3 (Medium)",
    4: "4 (High)",
    5: "5 (Critical)",
}


def _escape_c_string(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _build_path_conditions(paths: Tuple[str, ...], variable: str) -> str:
    if not paths:
        return "1"
    checks = []
    for raw_path in paths:
        escaped = _escape_c_string(raw_path)
        checks.append(f'strncmp({variable}, "{escaped}", {len(raw_path)}) == 0')
    return " || ".join(checks)


def _build_syscall_script(gap: CoverageGapSpec) -> str:
    probes = []
    for syscall in gap.target_syscalls:
        probes.append(f"kprobe:__x64_sys_{syscall}")
        probes.append(f"kprobe:__ia32_sys_{syscall}")
    header = ",\n".join(probes)
    return (
        f"{header}\n"
        "{\n"
        "    $ppid = curtask->real_parent->pid;\n"
        f'    printf("{{\\"e\\":\\"{gap.event_name}\\",\\"c\\":\\"%s\\",\\"p\\":%d,\\"pp\\":%d,\\"u\\":%d,\\"f\\":\\"%s\\"}}\\n", '
        'comm, pid, $ppid, uid, probe);\n'
        "}\n"
    )


def _build_path_script(gap: CoverageGapSpec) -> str:
    if gap.target_kernel_mode == KERNEL_MODE_6_8_LSM:
        condition = _build_path_conditions(gap.target_paths, "$target")
        return (
            "lsm:file_open\n"
            "{\n"
            "    $target = path(args->file->f_path);\n"
            f"    if ({condition})\n"
            "    {\n"
            "        $ppid = curtask->real_parent->pid;\n"
            f'        printf("{{\\"e\\":\\"{gap.event_name}\\",\\"c\\":\\"%s\\",\\"p\\":%d,\\"pp\\":%d,\\"u\\":%d,\\"f\\":\\"%s\\"}}\\n", '
            "comm, pid, $ppid, uid, $target);\n"
            "    }\n"
            "}\n"
        )
    condition = _build_path_conditions(gap.target_paths, "$target")
    return (
        "kprobe:do_sys_open\n"
        "{\n"
        "    $target = str(arg1);\n"
        f"    if ({condition})\n"
        "    {\n"
        "        $ppid = curtask->real_parent->pid;\n"
        f'        printf("{{\\"e\\":\\"{gap.event_name}\\",\\"c\\":\\"%s\\",\\"p\\":%d,\\"pp\\":%d,\\"u\\":%d,\\"f\\":\\"%s\\"}}\\n", '
        "comm, pid, $ppid, uid, $target);\n"
        "    }\n"
        "}\n"
    )


def _build_bpftrace_script(gap: CoverageGapSpec) -> str:
    if gap.target_syscalls:
        return _build_syscall_script(gap)
    return _build_path_script(gap)


def _build_rag_fact_sheet(request: SensorProposalRequest) -> str:
    gap = request.gap
    reproducer = request.reproducer
    criticality_label = CRITICALITY_LABELS.get(gap.base_criticality, "4 (High)")
    targets_summary = ", ".join(gap.target_paths or gap.target_syscalls) or reproducer.expected_target
    return (
        f"Fact Sheet: {gap.sensor_name}\n\n"
        "Script Objective\n\n"
        f"This sensor closes an analyst-identified coverage gap: {gap.gap_description}. "
        f"It monitors {targets_summary} in {gap.target_kernel_mode} mode and emits structured JSON events "
        f"with event key '{gap.event_name}' for correlation in MalTrace.\n\n"
        "Anomaly Patterns\n\n"
        f"Unexpected process interaction with {targets_summary}, especially from unprivileged user directories "
        f"(/tmp, /var/tmp, /dev/shm), short-lived shells, or processes not present in the clean VM baseline. "
        f"Validated against benign reproducer target '{reproducer.expected_target}'.\n\n"
        "Normal Patterns (Common False Positives)\n\n"
        "Routine operating system maintenance, package upgrades (apt, dpkg), and standard systemd service "
        "initialization that legitimately touch monitored paths or invoke monitored syscalls during boot.\n\n"
        "Base Criticality Level\n\n"
        f"{criticality_label} - Activity captured by {gap.sensor_name} indicates a high-signal tactic "
        "that warrants immediate review when absent from the clean baseline profile.\n\n"
        "Suggested Correlation\n\n"
        "Correlate events from this sensor with suspicious_exec (process lineage and execution path), "
        "privilege_escalation (UID/GID transitions), persistence_activity, and outbound network flows to "
        "distinguish malicious behavior from expected administrative tasks.\n"
    )


def _build_parser_spec(request: SensorProposalRequest) -> ParserSpec:
    gap = request.gap
    reproducer = request.reproducer
    sample_payload = {
        "e": gap.event_name,
        "c": "repro_tool",
        "p": 4242,
        "pp": 4200,
        "u": 1000,
        "f": reproducer.expected_target,
    }
    sample_line = "[ebpf:/dev/vport0p12] " + json.dumps(sample_payload, separators=(",", ":"))
    sensor_const = f"SENSOR_{gap.sensor_name.upper()}"
    kind_const = f"KIND_{gap.kind.upper()}"
    snippet = (
        f'{sensor_const} = "{gap.sensor_name}"\n'
        f'{kind_const} = "{gap.kind}"\n'
        f'EBPF_JSON_SPECS["{gap.event_name}"] = ({sensor_const}, {kind_const}, "c", "p", "pp", "u", "f")\n'
    )
    return ParserSpec(
        event_name=gap.event_name,
        sensor_name=gap.sensor_name,
        kind=gap.kind,
        comm_key="c",
        pid_key="p",
        ppid_key="pp",
        uid_key="u",
        target_key="f",
        is_severe=gap.is_severe,
        sample_event_line=sample_line,
        batch_digest_snippet=snippet,
    )


class TemplateSensorProposalGenerator(SensorProposalGenerator):
    def generate(self, request: SensorProposalRequest) -> GeneratedSensorArtifacts:
        return GeneratedSensorArtifacts(
            sensor_name=request.gap.sensor_name,
            target_kernel_mode=request.gap.target_kernel_mode,
            bpftrace_script=_build_bpftrace_script(request.gap),
            rag_fact_sheet=_build_rag_fact_sheet(request),
            parser_spec=_build_parser_spec(request),
            reproducer_commands=request.reproducer.commands,
        )
