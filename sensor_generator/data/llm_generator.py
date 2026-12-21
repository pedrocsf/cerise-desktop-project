import json
from typing import Callable

from sensor_generator.domain.entities import (
    GeneratedSensorArtifacts,
    ParserSpec,
    SensorProposalRequest,
)
from sensor_generator.domain.repositories import SensorProposalGenerator
from sensor_generator.domain.validators import REQUIRED_RAG_HEADERS


class LlmProposalFormatError(ValueError):
    pass


def build_analyst_only_prompt(request: SensorProposalRequest) -> str:
    gap = request.gap
    reproducer = request.reproducer
    headers_list = ", ".join(REQUIRED_RAG_HEADERS)
    return (
        "Generate a MalTrace eBPF sensor proposal as a single JSON object with keys: "
        '"bpftrace_script", "rag_fact_sheet", "sample_event_line", "batch_digest_snippet".\n'
        "Use ONLY the analyst specification below. Never assume untrusted telemetry.\n"
        f"sensor_name: {gap.sensor_name}\n"
        f"event_name: {gap.event_name}\n"
        f"kind: {gap.kind}\n"
        f"target_kernel_mode: {gap.target_kernel_mode}\n"
        f"base_criticality: {gap.base_criticality}\n"
        f"gap_description: {gap.gap_description}\n"
        f"target_paths: {list(gap.target_paths)}\n"
        f"target_syscalls: {list(gap.target_syscalls)}\n"
        f"reproducer_description: {reproducer.description}\n"
        f"reproducer_expected_target: {reproducer.expected_target}\n"
        f"required_rag_headers: {headers_list}\n"
    )


def _extract_json_object(raw_response: str) -> dict:
    cleaned = raw_response.strip()
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start < 0 or end <= start:
        raise LlmProposalFormatError("LLM response did not contain a JSON object.")
    try:
        parsed = json.loads(cleaned[start : end + 1])
    except ValueError as error:
        raise LlmProposalFormatError(f"Invalid JSON in LLM response: {error}") from error
    if not isinstance(parsed, dict):
        raise LlmProposalFormatError("LLM response root must be a JSON object.")
    return parsed


class LlmSensorProposalGenerator(SensorProposalGenerator):
    def __init__(self, llm_caller: Callable[[str], str]):
        self._llm_caller = llm_caller

    def generate(self, request: SensorProposalRequest) -> GeneratedSensorArtifacts:
        prompt = build_analyst_only_prompt(request)
        raw_response = self._llm_caller(prompt)
        payload = _extract_json_object(raw_response)

        required_fields = ("bpftrace_script", "rag_fact_sheet", "sample_event_line", "batch_digest_snippet")
        for field_name in required_fields:
            value = payload.get(field_name)
            if not isinstance(value, str) or not value.strip():
                raise LlmProposalFormatError(f"LLM response missing non-empty string field '{field_name}'.")

        gap = request.gap
        parser_spec = ParserSpec(
            event_name=gap.event_name,
            sensor_name=gap.sensor_name,
            kind=gap.kind,
            comm_key=str(payload.get("comm_key") or "c"),
            pid_key=str(payload.get("pid_key") or "p"),
            ppid_key=payload.get("ppid_key", "pp"),
            uid_key=str(payload.get("uid_key") or "u"),
            target_key=payload.get("target_key", "f"),
            is_severe=gap.is_severe,
            sample_event_line=payload["sample_event_line"],
            batch_digest_snippet=payload["batch_digest_snippet"],
        )
        return GeneratedSensorArtifacts(
            sensor_name=gap.sensor_name,
            target_kernel_mode=gap.target_kernel_mode,
            bpftrace_script=payload["bpftrace_script"],
            rag_fact_sheet=payload["rag_fact_sheet"],
            parser_spec=parser_spec,
            reproducer_commands=request.reproducer.commands,
        )
