from dataclasses import dataclass
import re
from typing import Any, Dict, List, Optional, Tuple

VERDICT_SAFE = "SAFE"
VERDICT_SUSPICIOUS = "SUSPICIOUS"
VERDICT_THREAT = "THREAT"
VERDICT_UNKNOWN = "UNKNOWN"
VALID_VERDICTS: Tuple[str, ...] = (
    VERDICT_SAFE,
    VERDICT_SUSPICIOUS,
    VERDICT_THREAT,
    VERDICT_UNKNOWN,
)

SEVERITY_MIN = 1
SEVERITY_MAX = 5
SEVERITY_HIGH_THRESHOLD = 4
SEVERITY_MID_THRESHOLD = 3
SEVERITY_UNKNOWN_LABEL = "Unknown"

SEVERITY_LABELS: Dict[int, str] = {
    1: "Informational",
    2: "Low",
    3: "Medium",
    4: "High",
    5: "Critical",
}

VERDICT_SEVERITY_BOUNDS: Dict[str, Tuple[int, int]] = {
    VERDICT_SAFE: (1, 2),
    VERDICT_SUSPICIOUS: (2, 3),
    VERDICT_THREAT: (4, 5),
}

CONFIDENCE_LOW = "LOW"
CONFIDENCE_MEDIUM = "MEDIUM"
CONFIDENCE_HIGH = "HIGH"
VALID_CONFIDENCES: Tuple[str, ...] = (
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_HIGH,
)

CONFIDENCE_RANK: Dict[str, int] = {
    CONFIDENCE_LOW: 1,
    CONFIDENCE_MEDIUM: 2,
    CONFIDENCE_HIGH: 3,
}

OCSF_SEVERITY_IDS: Dict[Optional[int], int] = {
    None: 0,
    1: 1,
    2: 2,
    3: 3,
    4: 4,
    5: 5,
}

OCSF_CONFIDENCE_IDS: Dict[str, int] = {
    CONFIDENCE_LOW: 1,
    CONFIDENCE_MEDIUM: 2,
    CONFIDENCE_HIGH: 3,
}

LOST_EVENTS_DEGRADED_THRESHOLD = 50

VERDICT_PATTERN = re.compile(
    r"\bVERDICT\b[\s*:`_]*(SAFE|SUSPICIOUS|THREAT|UNKNOWN)\b",
    re.IGNORECASE,
)
SEVERITY_PATTERN = re.compile(
    r"\bSEVERITY\b[\s*:`_]*([1-5])(?:\s*/\s*5)?\b",
    re.IGNORECASE,
)
CONFIDENCE_PATTERN = re.compile(
    r"\bCONFIDENCE\b[\s*:`_]*(LOW|MEDIUM|HIGH)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ClassificationContext:
    digest_stats: Optional[Dict[str, Any]] = None
    rag: Optional[Dict[str, Any]] = None
    search: Optional[Dict[str, Any]] = None
    external: bool = False


@dataclass(frozen=True)
class RawClassification:
    verdict: str
    severity: Optional[int]
    confidence: Optional[str]


@dataclass(frozen=True)
class BatchClassification:
    verdict: str
    severity: Optional[int]
    severity_label: str
    confidence: str
    raw_verdict: str
    raw_severity: Optional[int]
    raw_confidence: Optional[str]
    adjustments: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "severity": self.severity,
            "severity_label": self.severity_label,
            "ocsf_severity_id": OCSF_SEVERITY_IDS.get(self.severity, 0),
            "confidence": self.confidence,
            "ocsf_confidence_id": OCSF_CONFIDENCE_IDS.get(self.confidence, 0),
            "raw_verdict": self.raw_verdict,
            "raw_severity": self.raw_severity,
            "raw_confidence": self.raw_confidence,
            "adjustments": list(self.adjustments),
        }


def severity_label_for(severity: Optional[int]) -> str:
    if severity is None:
        return SEVERITY_UNKNOWN_LABEL
    return SEVERITY_LABELS.get(severity, SEVERITY_UNKNOWN_LABEL)


def parse_raw_classification(response: str) -> RawClassification:
    if not response:
        return RawClassification(verdict=VERDICT_UNKNOWN, severity=None, confidence=None)
    text = response if isinstance(response, str) else str(response)
    verdict_match = VERDICT_PATTERN.search(text)
    severity_match = SEVERITY_PATTERN.search(text)
    confidence_match = CONFIDENCE_PATTERN.search(text)
    verdict = verdict_match.group(1).upper() if verdict_match else VERDICT_UNKNOWN
    severity = int(severity_match.group(1)) if severity_match else None
    confidence = confidence_match.group(1).upper() if confidence_match else None
    return RawClassification(verdict=verdict, severity=severity, confidence=confidence)


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _collect_degradation_reasons(digest_stats: Optional[Dict[str, Any]]) -> List[str]:
    if not isinstance(digest_stats, dict):
        return []
    reasons: List[str] = []
    silent = digest_stats.get("silent_sensors")
    if isinstance(silent, list) and silent:
        reasons.append(f"silent sensors ({', '.join(str(s) for s in silent)})")
    sensor_health = digest_stats.get("sensor_health")
    if isinstance(sensor_health, dict):
        dead = sorted(str(name) for name, info in sensor_health.items() if isinstance(info, dict) and info.get("dead"))
        if dead:
            reasons.append(f"dead sensors ({', '.join(dead)})")
    lost_events = _safe_int(digest_stats.get("lost_events"), 0)
    if lost_events >= LOST_EVENTS_DEGRADED_THRESHOLD:
        reasons.append(f"high lost_events ({lost_events})")
    return reasons


def _enforce_verdict_severity_invariant(
    verdict: str,
    severity: Optional[int],
    adjustments: List[str],
) -> Optional[int]:
    if verdict == VERDICT_UNKNOWN:
        if severity is not None:
            adjustments.append(f"Cleared severity {severity} because verdict is UNKNOWN")
        return None
    bounds = VERDICT_SEVERITY_BOUNDS.get(verdict)
    if bounds is None:
        return severity
    min_sev, max_sev = bounds
    if severity is None:
        adjustments.append(
            f"Assigned default severity {min_sev} ({severity_label_for(min_sev)}) for {verdict}"
        )
        return min_sev
    if severity < min_sev:
        adjustments.append(
            f"Raised severity from {severity} to {min_sev} ({severity_label_for(min_sev)}) to match {verdict} bounds ({min_sev}-{max_sev})"
        )
        return min_sev
    if severity > max_sev:
        adjustments.append(
            f"Capped severity from {severity} to {max_sev} ({severity_label_for(max_sev)}) to match {verdict} bounds ({min_sev}-{max_sev})"
        )
        return max_sev
    return severity


def _derive_default_confidence(
    verdict: str,
    context: ClassificationContext,
    degraded: bool,
) -> str:
    if verdict == VERDICT_UNKNOWN:
        return CONFIDENCE_LOW
    if verdict == VERDICT_SAFE:
        return CONFIDENCE_LOW if degraded else CONFIDENCE_HIGH
    rag = context.rag if isinstance(context.rag, dict) else {}
    rag_conf = str(rag.get("confidence") or "").strip().upper()
    search = context.search if isinstance(context.search, dict) else {}
    search_performed = bool(search.get("performed", False))
    if verdict == VERDICT_THREAT:
        if rag_conf == CONFIDENCE_HIGH or search_performed:
            return CONFIDENCE_HIGH
        return CONFIDENCE_MEDIUM
    if rag_conf in (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM):
        return CONFIDENCE_MEDIUM
    return CONFIDENCE_LOW


def _cap_confidence(
    current: str,
    ceiling: str,
    reason: str,
    adjustments: List[str],
) -> str:
    if CONFIDENCE_RANK[current] <= CONFIDENCE_RANK[ceiling]:
        return current
    adjustments.append(f"Capped confidence from {current} to {ceiling}: {reason}")
    return ceiling


def _apply_confidence_caps(
    verdict: str,
    confidence: str,
    context: ClassificationContext,
    degradation_reasons: List[str],
    adjustments: List[str],
) -> str:
    if verdict == VERDICT_UNKNOWN:
        return _cap_confidence(confidence, CONFIDENCE_LOW, "verdict is UNKNOWN", adjustments)

    digest_stats = context.digest_stats if isinstance(context.digest_stats, dict) else {}
    silent_sensors = digest_stats.get("silent_sensors")
    has_silent = isinstance(silent_sensors, list) and len(silent_sensors) > 0
    rag = context.rag if isinstance(context.rag, dict) else {}
    rag_conf = str(rag.get("confidence") or "").strip().upper()
    hyde_degraded = bool(rag.get("hyde_degraded", False))
    search = context.search if isinstance(context.search, dict) else {}
    search_performed = bool(search.get("performed", False))

    if degradation_reasons and not context.external:
        joined = "; ".join(degradation_reasons)
        if verdict == VERDICT_SUSPICIOUS:
            confidence = _cap_confidence(confidence, CONFIDENCE_LOW, f"degraded telemetry ({joined})", adjustments)
        elif verdict == VERDICT_THREAT and has_silent:
            confidence = _cap_confidence(confidence, CONFIDENCE_MEDIUM, f"partial sensor blind spot ({joined})", adjustments)

    if verdict == VERDICT_SUSPICIOUS and rag_conf in (CONFIDENCE_LOW, "NONE", "") and not search_performed:
        confidence = _cap_confidence(
            confidence,
            CONFIDENCE_LOW,
            "ambiguous verdict without corroborating RAG or external search",
            adjustments,
        )

    if verdict == VERDICT_SUSPICIOUS and hyde_degraded:
        confidence = _cap_confidence(confidence, CONFIDENCE_MEDIUM, "HyDE retrieval degraded", adjustments)

    return confidence


def classify_batch_response(
    response: str,
    context: Optional[ClassificationContext] = None,
) -> BatchClassification:
    ctx = context if context is not None else ClassificationContext()
    raw = parse_raw_classification(response)
    adjustments: List[str] = []

    verdict = raw.verdict
    severity = raw.severity
    degradation_reasons = [] if ctx.external else _collect_degradation_reasons(ctx.digest_stats)

    if verdict == VERDICT_SAFE and degradation_reasons:
        joined = "; ".join(degradation_reasons)
        adjustments.append(
            f"Changed verdict from SAFE to UNKNOWN due to degraded telemetry ({joined})"
        )
        verdict = VERDICT_UNKNOWN
        severity = None

    severity = _enforce_verdict_severity_invariant(verdict, severity, adjustments)

    if raw.confidence in VALID_CONFIDENCES:
        confidence = raw.confidence
    else:
        confidence = _derive_default_confidence(verdict, ctx, bool(degradation_reasons))

    confidence = _apply_confidence_caps(verdict, confidence, ctx, degradation_reasons, adjustments)

    return BatchClassification(
        verdict=verdict,
        severity=severity,
        severity_label=severity_label_for(severity),
        confidence=confidence,
        raw_verdict=raw.verdict,
        raw_severity=raw.severity,
        raw_confidence=raw.confidence,
        adjustments=tuple(adjustments),
    )


def format_severity_display(severity: Optional[int]) -> str:
    if severity is None:
        return "N/A"
    return f"{severity} / {SEVERITY_MAX} ({severity_label_for(severity)})"
