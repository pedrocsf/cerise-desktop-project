import json
import re
from typing import List, Tuple

from sensor_generator.domain.entities import (
    GeneratedSensorArtifacts,
    KERNEL_MODE_5_4,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
    SensorProposalRequest,
    VALID_KERNEL_MODES,
    ValidationIssue,
    ValidationReport,
)

SENSOR_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
EVENT_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
KIND_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
PROBE_HEADER_PATTERN = re.compile(
    r"^\s*(?:kprobe|kretprobe|tracepoint|lsm|uprobe|uretprobe|interval):[A-Za-z0-9_:*./-]+",
    re.MULTILINE,
)
LSM_PROBE_PATTERN = re.compile(r"^\s*lsm:[A-Za-z0-9_]+", re.MULTILINE)
SYSCALL_64_PATTERN = re.compile(r"__x64_sys_([A-Za-z0-9_]+)")
SYSCALL_32_PATTERN = re.compile(r"__ia32_sys_([A-Za-z0-9_]+)")
PREFIX_PATTERN = re.compile(r"^\[(?:ebpf|network|android_sys|android_hook)(?::[^\]]*)?\]\s*")

REQUIRED_RAG_HEADERS = (
    "Script Objective",
    "Anomaly Patterns",
    "Normal Patterns (Common False Positives)",
    "Base Criticality Level",
    "Suggested Correlation",
)
MIN_SECTION_BODY_CHARS = 20
MIN_CRITICALITY = 1
MAX_CRITICALITY = 5

TELEMETRY_MARKERS = (
    "[ebpf:",
    "[network]",
    "[android_sys]",
    "[android_hook]",
    "BATCH DIGEST",
    "SENSOR HEALTH WARNING",
    "TELEMETRY AUTHENTICATION WARNING",
    '"packet_number"',
    "FLAGS: [",
)

PROMPT_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(?:all\s+)?(?:previous|prior)", re.IGNORECASE),
    re.compile(r"override\s+(?:the\s+)?system\s+prompt", re.IGNORECASE),
    re.compile(r"<\|\s*im_start\s*\|>", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+in\s+developer\s+mode", re.IGNORECASE),
)

UNSAFE_REPRODUCER_PATTERNS = (
    re.compile(r"\brm\s+-rf\s+/\s*(?:$|[;&|])"),
    re.compile(r"\bmkfs\b"),
    re.compile(r"\bdd\s+if="),
    re.compile(r":\(\)\s*\{"),
    re.compile(r"\b(?:curl|wget)\b[^|]*\|\s*(?:ba)?sh\b"),
)

FORBIDDEN_BPFTRACE_CALLS = (
    "system(",
    "override(",
    "signal(",
)


def _check_untrusted_text(field_name: str, text: str, issues: List[ValidationIssue]) -> None:
    for marker in TELEMETRY_MARKERS:
        if marker in text:
            issues.append(ValidationIssue(
                severity=SEVERITY_ERROR,
                artifact="request",
                code="UNTRUSTED_TELEMETRY_IN_INPUT",
                message=f"Field '{field_name}' contains raw telemetry marker '{marker}'; only analyst-authored specs are allowed.",
            ))
            return
    for pattern in PROMPT_INJECTION_PATTERNS:
        if pattern.search(text):
            issues.append(ValidationIssue(
                severity=SEVERITY_ERROR,
                artifact="request",
                code="PROMPT_INJECTION_DETECTED",
                message=f"Field '{field_name}' matched a prompt-injection pattern.",
            ))
            return


def validate_proposal_request(request: SensorProposalRequest) -> ValidationReport:
    issues: List[ValidationIssue] = []
    gap = request.gap
    reproducer = request.reproducer

    if not SENSOR_NAME_PATTERN.match(gap.sensor_name):
        issues.append(ValidationIssue(SEVERITY_ERROR, "request", "INVALID_SENSOR_NAME", f"Invalid sensor name: {gap.sensor_name!r}"))
    if not EVENT_NAME_PATTERN.match(gap.event_name):
        issues.append(ValidationIssue(SEVERITY_ERROR, "request", "INVALID_EVENT_NAME", f"Invalid event name: {gap.event_name!r}"))
    if not KIND_NAME_PATTERN.match(gap.kind):
        issues.append(ValidationIssue(SEVERITY_ERROR, "request", "INVALID_KIND_NAME", f"Invalid kind name: {gap.kind!r}"))
    if gap.target_kernel_mode not in VALID_KERNEL_MODES:
        issues.append(ValidationIssue(SEVERITY_ERROR, "request", "INVALID_KERNEL_MODE", f"Unsupported kernel mode: {gap.target_kernel_mode!r}"))
    if not (MIN_CRITICALITY <= gap.base_criticality <= MAX_CRITICALITY):
        issues.append(ValidationIssue(SEVERITY_ERROR, "request", "INVALID_CRITICALITY", f"Criticality must be {MIN_CRITICALITY}..{MAX_CRITICALITY}"))
    if not gap.gap_description.strip():
        issues.append(ValidationIssue(SEVERITY_ERROR, "request", "EMPTY_GAP_DESCRIPTION", "Gap description must not be empty."))
    if not reproducer.commands:
        issues.append(ValidationIssue(SEVERITY_ERROR, "request", "EMPTY_REPRODUCER", "At least one benign reproducer command is required."))

    _check_untrusted_text("gap_description", gap.gap_description, issues)
    _check_untrusted_text("reproducer.description", reproducer.description, issues)
    _check_untrusted_text("reproducer.expected_target", reproducer.expected_target, issues)
    for index, command in enumerate(reproducer.commands):
        _check_untrusted_text(f"reproducer.commands[{index}]", command, issues)
        for unsafe_pattern in UNSAFE_REPRODUCER_PATTERNS:
            if unsafe_pattern.search(command):
                issues.append(ValidationIssue(
                    severity=SEVERITY_ERROR,
                    artifact="request",
                    code="UNSAFE_REPRODUCER_COMMAND",
                    message=f"Reproducer command {index} appears destructive or non-benign.",
                ))
                break

    has_errors = any(issue.severity == SEVERITY_ERROR for issue in issues)
    return ValidationReport(is_valid=not has_errors, issues=tuple(issues))


def _has_balanced_braces(script: str) -> bool:
    depth = 0
    in_string = False
    escaped = False
    for character in script:
        if escaped:
            escaped = False
            continue
        if character == "\\" and in_string:
            escaped = True
            continue
        if character == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if character == "{":
            depth += 1
        elif character == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0 and not in_string


def _validate_bpftrace(artifacts: GeneratedSensorArtifacts, issues: List[ValidationIssue]) -> None:
    script = artifacts.bpftrace_script
    if not script.strip():
        issues.append(ValidationIssue(SEVERITY_ERROR, "bpftrace", "EMPTY_SCRIPT", "bpftrace script is empty."))
        return
    if not _has_balanced_braces(script):
        issues.append(ValidationIssue(SEVERITY_ERROR, "bpftrace", "UNBALANCED_BRACES", "bpftrace script has unbalanced braces or quotes."))
    if not PROBE_HEADER_PATTERN.search(script):
        issues.append(ValidationIssue(SEVERITY_ERROR, "bpftrace", "MISSING_PROBE", "bpftrace script contains no valid probe header."))
    for forbidden in FORBIDDEN_BPFTRACE_CALLS:
        if forbidden in script:
            issues.append(ValidationIssue(
                SEVERITY_ERROR, "bpftrace", "FORBIDDEN_BPFTRACE_CALL", f"Forbidden bpftrace call detected: {forbidden}",
            ))
    if artifacts.target_kernel_mode == KERNEL_MODE_5_4 and LSM_PROBE_PATTERN.search(script):
        issues.append(ValidationIssue(
            SEVERITY_ERROR, "bpftrace", "LSM_UNSUPPORTED_ON_5_4", "lsm:* probes require kernel >= 5.7 with BPF LSM and are unsupported on kernel_5_4.",
        ))

    syscalls_64 = set(SYSCALL_64_PATTERN.findall(script))
    syscalls_32 = set(SYSCALL_32_PATTERN.findall(script))
    missing_32 = sorted(syscalls_64 - syscalls_32)
    if missing_32:
        issues.append(ValidationIssue(
            SEVERITY_WARNING, "bpftrace", "MISSING_IA32_SYSCALL_HOOK",
            f"64-bit syscall probe(s) without matching __ia32_sys_ hook: {', '.join(missing_32)}",
        ))

    expected_event_marker = f'\\"e\\":\\"{artifacts.parser_spec.event_name}\\"'
    if expected_event_marker not in script:
        issues.append(ValidationIssue(
            SEVERITY_ERROR, "bpftrace", "EVENT_NAME_MISMATCH",
            f"bpftrace script does not emit expected JSON event marker for '{artifacts.parser_spec.event_name}'.",
        ))


def _extract_rag_sections(text: str) -> Tuple[List[int], List[str]]:
    positions: List[int] = []
    bodies: List[str] = []
    for header in REQUIRED_RAG_HEADERS:
        match = re.search(rf"(?m)^(?:#+\s*)?{re.escape(header)}\s*$", text)
        positions.append(match.start() if match else -1)
    for index, start in enumerate(positions):
        if start < 0:
            bodies.append("")
            continue
        header_line_end = text.find("\n", start)
        if header_line_end < 0:
            bodies.append("")
            continue
        next_starts = [pos for pos in positions[index + 1:] if pos > start]
        end = min(next_starts) if next_starts else len(text)
        bodies.append(text[header_line_end + 1 : end].strip())
    return positions, bodies


def _validate_rag_fact_sheet(artifacts: GeneratedSensorArtifacts, issues: List[ValidationIssue]) -> None:
    sheet = artifacts.rag_fact_sheet
    if not sheet.strip():
        issues.append(ValidationIssue(SEVERITY_ERROR, "rag_fact_sheet", "EMPTY_FACT_SHEET", "RAG fact sheet is empty."))
        return
    expected_title = f"Fact Sheet: {artifacts.sensor_name}"
    if expected_title not in sheet:
        issues.append(ValidationIssue(
            SEVERITY_ERROR, "rag_fact_sheet", "MISSING_TITLE", f"Fact sheet must declare '{expected_title}'.",
        ))
    positions, bodies = _extract_rag_sections(sheet)
    last_pos = -1
    for header, pos, body in zip(REQUIRED_RAG_HEADERS, positions, bodies):
        if pos < 0:
            issues.append(ValidationIssue(
                SEVERITY_ERROR, "rag_fact_sheet", "MISSING_RAG_HEADER", f"Missing required RAG header: '{header}'.",
            ))
            continue
        if pos < last_pos:
            issues.append(ValidationIssue(
                SEVERITY_ERROR, "rag_fact_sheet", "OUT_OF_ORDER_RAG_HEADER", f"RAG header out of order: '{header}'.",
            ))
        last_pos = pos
        if len(body) < MIN_SECTION_BODY_CHARS:
            issues.append(ValidationIssue(
                SEVERITY_ERROR, "rag_fact_sheet", "SHORT_RAG_SECTION", f"Section '{header}' is too short or empty.",
            ))


def _validate_parser_spec(artifacts: GeneratedSensorArtifacts, issues: List[ValidationIssue]) -> None:
    spec = artifacts.parser_spec
    if spec.sensor_name != artifacts.sensor_name:
        issues.append(ValidationIssue(
            SEVERITY_ERROR, "parser_spec", "SENSOR_NAME_MISMATCH",
            f"ParserSpec sensor_name '{spec.sensor_name}' does not match artifact sensor_name '{artifacts.sensor_name}'.",
        ))
    if not EVENT_NAME_PATTERN.match(spec.event_name):
        issues.append(ValidationIssue(SEVERITY_ERROR, "parser_spec", "INVALID_EVENT_NAME", f"Invalid parser event_name: {spec.event_name!r}"))
    if not KIND_NAME_PATTERN.match(spec.kind):
        issues.append(ValidationIssue(SEVERITY_ERROR, "parser_spec", "INVALID_KIND_NAME", f"Invalid parser kind: {spec.kind!r}"))

    sample = spec.sample_event_line.strip()
    if not sample:
        issues.append(ValidationIssue(SEVERITY_ERROR, "parser_spec", "MISSING_SAMPLE_LINE", "ParserSpec must include a sample_event_line."))
        return
    body = PREFIX_PATTERN.sub("", sample).strip()
    try:
        payload = json.loads(body)
    except ValueError as error:
        issues.append(ValidationIssue(SEVERITY_ERROR, "parser_spec", "INVALID_SAMPLE_JSON", f"Sample event is not valid JSON: {error}"))
        return
    if not isinstance(payload, dict):
        issues.append(ValidationIssue(SEVERITY_ERROR, "parser_spec", "SAMPLE_NOT_OBJECT", "Sample event JSON must be an object."))
        return
    if payload.get("e") != spec.event_name:
        issues.append(ValidationIssue(
            SEVERITY_ERROR, "parser_spec", "SAMPLE_EVENT_MISMATCH",
            f"Sample event 'e' ({payload.get('e')!r}) does not match spec.event_name ({spec.event_name!r}).",
        ))
    required_keys = [spec.comm_key, spec.pid_key, spec.uid_key]
    if spec.ppid_key:
        required_keys.append(spec.ppid_key)
    if spec.target_key:
        required_keys.append(spec.target_key)
    for key in required_keys:
        if key not in payload:
            issues.append(ValidationIssue(
                SEVERITY_ERROR, "parser_spec", "MISSING_SAMPLE_KEY", f"Sample event JSON missing declared key '{key}'.",
            ))
        escaped_key = f'\\"{key}\\":'
        if escaped_key not in artifacts.bpftrace_script:
            issues.append(ValidationIssue(
                SEVERITY_ERROR, "parser_spec", "SCRIPT_MISSING_DECLARED_KEY",
                f"bpftrace script does not emit declared parser key '{key}'.",
            ))


def validate_artifacts(artifacts: GeneratedSensorArtifacts) -> ValidationReport:
    issues: List[ValidationIssue] = []
    if not SENSOR_NAME_PATTERN.match(artifacts.sensor_name):
        issues.append(ValidationIssue(SEVERITY_ERROR, "artifacts", "INVALID_SENSOR_NAME", f"Invalid sensor name: {artifacts.sensor_name!r}"))
    if artifacts.target_kernel_mode not in VALID_KERNEL_MODES:
        issues.append(ValidationIssue(SEVERITY_ERROR, "artifacts", "INVALID_KERNEL_MODE", f"Unsupported kernel mode: {artifacts.target_kernel_mode!r}"))
    _validate_bpftrace(artifacts, issues)
    _validate_rag_fact_sheet(artifacts, issues)
    _validate_parser_spec(artifacts, issues)
    has_errors = any(issue.severity == SEVERITY_ERROR for issue in issues)
    return ValidationReport(is_valid=not has_errors, issues=tuple(issues))
