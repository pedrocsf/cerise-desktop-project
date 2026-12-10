from datetime import datetime, timezone
import os
import re
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional, Tuple

import batch_digest

DEFAULT_COMPILE_TIMEOUT_SECONDS = 30
COMPILE_PASSES = 2
LOG_EXCERPT_LINES = 25
MAX_DIGEST_LINES = 120
MAX_SAMPLE_EVENTS = 40
SAMPLE_EVENT_MAX_CHARS = 180
MONOSPACE_WRAP_WIDTH = 105
PARAGRAPH_TOKEN_MAX_CHARS = 85
DEFAULT_UNKNOWN = "unknown"
DEFAULT_NO_SEARCH_NOTE = "No external search was performed for this batch."

VERDICT_SAFE = "SAFE"
VERDICT_SUSPICIOUS = "SUSPICIOUS"
VERDICT_THREAT = "THREAT"
VERDICT_UNKNOWN = "UNKNOWN"

SEVERITY_MIN = 1
SEVERITY_MAX = 5
SEVERITY_HIGH_THRESHOLD = 4
SEVERITY_MID_THRESHOLD = 3

VERDICT_PATTERN = re.compile(
    r"\bVERDICT\b[\s*:`_]*(SAFE|SUSPICIOUS|THREAT)\b",
    re.IGNORECASE,
)
SEVERITY_PATTERN = re.compile(
    r"\bSEVERITY\b[\s*:`_]*([1-5])(?:\s*/\s*5)?\b",
    re.IGNORECASE,
)
ANALYSIS_LABEL_PATTERN = re.compile(
    r"^(\s*(?:\*{1,2}|_{1,2})?(?:VERDICT|SEVERITY|ANALYSIS|ATT(?:&|A)?CK)(?:\*{1,2}|_{1,2})?\s*:)(.*)$",
    re.IGNORECASE,
)
PDF_METADATA_UNSAFE_PATTERN = re.compile(r"[^A-Za-z0-9 .\-:/()]")

UNICODE_REPLACEMENTS: Tuple[Tuple[str, str], ...] = (
    ("\u26a0\ufe0f", "[!]"),
    ("\u26a0", "[!]"),
    ("\u2014", "--"),
    ("\u2013", "-"),
    ("\u2192", "->"),
    ("\u2190", "<-"),
    ("\u201c", '"'),
    ("\u201d", '"'),
    ("\u2018", "'"),
    ("\u2019", "'"),
    ("\u00a0", " "),
    ("\u2026", "..."),
)

LATEX_SPECIAL_CHARS: Dict[str, str] = {
    "\\": r"\textbackslash{}",
    "{": r"\{",
    "}": r"\}",
    "$": r"\$",
    "&": r"\&",
    "#": r"\#",
    "_": r"\_",
    "%": r"\%",
    "^": r"\textasciicircum{}",
    "~": r"\textasciitilde{}",
    "<": r"\textless{}",
    ">": r"\textgreater{}",
    "|": r"\textbar{}",
}

LATEX_TRANSLATION_TABLE = str.maketrans(LATEX_SPECIAL_CHARS)


class ReportBuildError(RuntimeError):
    def __init__(self, message: str, log_excerpt: str = ""):
        super().__init__(message)
        self.message = message
        self.log_excerpt = log_excerpt


def _sanitize_unicode_for_latex(text: str) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    for source, replacement in UNICODE_REPLACEMENTS:
        normalized = normalized.replace(source, replacement)
    cleaned_chars: List[str] = []
    for ch in normalized:
        code = ord(ch)
        if ch in ("\n", "\t"):
            cleaned_chars.append(ch)
        elif code < 32 or (0x7F <= code <= 0x9F) or code == 0xAD:
            continue
        elif code > 0xFF:
            cleaned_chars.append("?")
        else:
            cleaned_chars.append(ch)
    return "".join(cleaned_chars)


def escape_latex(text: Any) -> str:
    if text is None:
        return ""
    raw = text if isinstance(text, str) else str(text)
    if not raw:
        return ""
    sanitized = _sanitize_unicode_for_latex(raw)
    return sanitized.translate(LATEX_TRANSLATION_TABLE)


def _escape_latex_safe_brackets(text: Any) -> str:
    return escape_latex(text).replace("[", "{[}").replace("]", "{]}")


def _sanitize_pdf_metadata(text: Any) -> str:
    if text is None:
        return ""
    raw = text if isinstance(text, str) else str(text)
    for source, replacement in UNICODE_REPLACEMENTS:
        raw = raw.replace(source, replacement)
    cleaned = PDF_METADATA_UNSAFE_PATTERN.sub(" ", raw)
    return " ".join(cleaned.split())


def extract_verdict_and_severity(response: str) -> Tuple[str, Optional[int]]:
    if not response:
        return VERDICT_UNKNOWN, None
    text = response if isinstance(response, str) else str(response)
    verdict_match = VERDICT_PATTERN.search(text)
    severity_match = SEVERITY_PATTERN.search(text)
    verdict = verdict_match.group(1).upper() if verdict_match else VERDICT_UNKNOWN
    severity = int(severity_match.group(1)) if severity_match else None
    return verdict, severity


def _first_non_empty(*values: Any, default: str = DEFAULT_UNKNOWN) -> str:
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return default


def _format_timestamp(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return "N/A"
    if isinstance(value, (int, float)):
        try:
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OSError, OverflowError, ValueError):
            return "N/A"
    text = str(value).strip()
    return text or "N/A"


def _safe_int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_float(value: Any, default: float = 0.0) -> float:
    if value is None or isinstance(value, bool):
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _truncate_text(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    if max_chars <= 3:
        return text[:max_chars]
    return text[: max_chars - 3] + "..."


def _normalize_rag(raw_rag: Any) -> Dict[str, Any]:
    rag = raw_rag if isinstance(raw_rag, dict) else {}
    raw_categories = rag.get("categories")
    categories = [str(item) for item in raw_categories] if isinstance(raw_categories, list) else []
    return {
        "category": _first_non_empty(rag.get("category"), default="N/A"),
        "confidence": _first_non_empty(rag.get("confidence"), default="NONE"),
        "score": round(_safe_float(rag.get("score"), 0.0), 2),
        "dense_similarity": round(_safe_float(rag.get("dense_similarity"), 0.0), 2),
        "categories": categories,
        "hyde_degraded": bool(rag.get("hyde_degraded", False)),
    }


def _normalize_technique(item: Any) -> Optional[Dict[str, Any]]:
    if isinstance(item, str):
        tid = item.strip()
        if not tid:
            return None
        return {"id": tid, "name": "", "tactic": "", "tactics": [], "url": "", "replaces": None}
    if not isinstance(item, dict):
        return None
    tid = str(item.get("id") or "").strip()
    if not tid:
        return None
    raw_tactics = item.get("tactics")
    if isinstance(raw_tactics, list):
        tactics = [str(t).strip() for t in raw_tactics if str(t).strip()]
    elif isinstance(raw_tactics, str) and raw_tactics.strip():
        tactics = [raw_tactics.strip()]
    else:
        single_tactic = str(item.get("tactic") or "").strip()
        tactics = [single_tactic] if single_tactic else []
    replaces = item.get("replaces")
    replaces_str = str(replaces).strip() if replaces else None
    return {
        "id": tid,
        "name": str(item.get("name") or "").strip(),
        "tactic": ", ".join(tactics),
        "tactics": tactics,
        "url": str(item.get("url") or "").strip(),
        "replaces": replaces_str,
    }


def _normalize_dropped_attack(raw_items: Any) -> List[Dict[str, str]]:
    if not isinstance(raw_items, list):
        return []
    result: List[Dict[str, str]] = []
    for item in raw_items:
        if isinstance(item, dict):
            tid = str(item.get("id") or "").strip()
            reason = str(item.get("reason") or "").strip()
            if tid:
                result.append({"id": tid, "reason": reason})
        elif isinstance(item, str) and item.strip():
            result.append({"id": item.strip(), "reason": ""})
    return result


def _normalize_replaced_attack(raw_replaced: Any, techniques: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    replaced: List[Dict[str, str]] = []
    seen = set()
    if isinstance(raw_replaced, list):
        for item in raw_replaced:
            if isinstance(item, dict):
                old_id = str(item.get("from") or item.get("old") or item.get("replaces") or "").strip()
                new_id = str(item.get("to") or item.get("new") or item.get("id") or "").strip()
                if old_id and new_id and (old_id, new_id) not in seen:
                    seen.add((old_id, new_id))
                    replaced.append({"from": old_id, "to": new_id})
    for tech in techniques:
        old_id = tech.get("replaces")
        new_id = tech.get("id")
        if old_id and new_id and (old_id, new_id) not in seen:
            seen.add((old_id, new_id))
            replaced.append({"from": old_id, "to": new_id})
    return replaced


def _normalize_attack(raw_attack: Any) -> Dict[str, Any]:
    attack = raw_attack if isinstance(raw_attack, dict) else {}
    raw_techniques = attack.get("techniques")
    techniques: List[Dict[str, Any]] = []
    if isinstance(raw_techniques, list):
        for item in raw_techniques:
            normalized = _normalize_technique(item)
            if normalized is not None:
                techniques.append(normalized)
    raw_dropped = attack.get("dropped") if attack.get("dropped") is not None else attack.get("rejected")
    dropped = _normalize_dropped_attack(raw_dropped)
    replaced = _normalize_replaced_attack(attack.get("replaced"), techniques)
    return {
        "version": str(attack.get("version") or "").strip(),
        "techniques": techniques,
        "dropped": dropped,
        "rejected": dropped,
        "replaced": replaced,
    }


def _normalize_search(raw_search: Any) -> Dict[str, Any]:
    if not isinstance(raw_search, dict):
        return {
            "performed": False,
            "note": DEFAULT_NO_SEARCH_NOTE,
            "terms": [],
            "results": [],
        }
    performed = bool(raw_search.get("performed", False))
    raw_note = raw_search.get("note")
    note = str(raw_note).strip() if raw_note else ("" if performed else DEFAULT_NO_SEARCH_NOTE)
    raw_terms = raw_search.get("terms")
    terms = [str(t).strip() for t in raw_terms if str(t).strip()] if isinstance(raw_terms, list) else []
    raw_items = raw_search.get("sources") if raw_search.get("sources") is not None else raw_search.get("results")
    results: List[Dict[str, str]] = []
    if isinstance(raw_items, list):
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            results.append({
                "term": str(item.get("term") or item.get("indicator") or "").strip(),
                "type": str(item.get("type") or item.get("kind") or "").strip(),
                "title": str(item.get("title") or "").strip(),
                "url": str(item.get("url") or "").strip(),
                "snippet": str(item.get("snippet") or item.get("summary") or "").strip(),
            })
    return {
        "performed": performed,
        "note": note,
        "terms": terms,
        "results": results,
    }


def _normalize_sensor_health(raw_health: Any) -> Dict[str, Dict[str, Any]]:
    if not isinstance(raw_health, dict):
        return {}
    normalized: Dict[str, Dict[str, Any]] = {}
    for name, record in sorted(raw_health.items()):
        if not isinstance(record, dict):
            continue
        normalized[str(name)] = {
            "heartbeats": _safe_int(record.get("heartbeats"), 0),
            "last_sequence": record.get("last_sequence"),
            "gaps": _safe_int(record.get("gaps"), 0),
            "restarts": _safe_int(record.get("restarts"), 0),
            "dead": bool(record.get("dead", False)),
        }
    return normalized


def _normalize_digest_stats(raw_stats: Any) -> Dict[str, Any]:
    stats = raw_stats if isinstance(raw_stats, dict) else {}
    heartbeat = stats.get("heartbeat_sensors")
    silent = stats.get("silent_sensors")
    return {
        "total": _safe_int(stats.get("total"), 0),
        "control_noise": _safe_int(stats.get("control_noise"), 0),
        "parsed": _safe_int(stats.get("parsed"), 0),
        "unparsed": _safe_int(stats.get("unparsed"), 0),
        "groups": _safe_int(stats.get("groups"), 0),
        "in_baseline": _safe_int(stats.get("in_baseline"), 0),
        "lost_events": _safe_int(stats.get("lost_events"), 0),
        "auth_failures": _safe_int(stats.get("auth_failures"), 0),
        "heartbeat_sensors": [str(s) for s in heartbeat] if isinstance(heartbeat, list) else [],
        "silent_sensors": [str(s) for s in silent] if isinstance(silent, list) else [],
        "sensor_health": _normalize_sensor_health(stats.get("sensor_health")),
    }


def _resolve_digest(batch: Dict[str, Any], events: List[str]) -> Tuple[str, Dict[str, Any]]:
    raw_digest_text = batch.get("digest_text")
    raw_digest_stats = batch.get("digest_stats")
    digest_text = str(raw_digest_text) if isinstance(raw_digest_text, str) and raw_digest_text.strip() else ""
    if not digest_text and events:
        try:
            computed = batch_digest.build_digest(events)
            digest_text = computed.text
            if not isinstance(raw_digest_stats, dict) or not raw_digest_stats:
                raw_digest_stats = computed.stats
        except Exception:
            digest_text = ""
    return digest_text, _normalize_digest_stats(raw_digest_stats)


def prepare_batch_report_data(
    batch: dict,
    *,
    external: bool = False,
    llm_info: Optional[dict] = None,
) -> dict:
    source = batch if isinstance(batch, dict) else {}
    llm_meta = llm_info if isinstance(llm_info, dict) else {}
    batch_id = source.get("id", 0)
    default_label = f"External #{batch_id}" if external else f"Batch #{batch_id}"
    label = _first_non_empty(source.get("label"), default=default_label)

    raw_events = source.get("events")
    events = [str(line) for line in raw_events] if isinstance(raw_events, list) else []
    event_count = _safe_int(source.get("event_count"), len(events)) if source.get("event_count") is not None else len(events)

    response = str(source.get("response") or "")
    verdict, severity = extract_verdict_and_severity(response)
    if verdict == VERDICT_UNKNOWN and source.get("verdict"):
        candidate_verdict = str(source.get("verdict")).strip().upper()
        if candidate_verdict in (VERDICT_SAFE, VERDICT_SUSPICIOUS, VERDICT_THREAT):
            verdict = candidate_verdict
    if severity is None and source.get("severity") is not None:
        candidate_sev = _safe_int(source.get("severity"), -1)
        if SEVERITY_MIN <= candidate_sev <= SEVERITY_MAX:
            severity = candidate_sev

    created_source = source.get("created_at") if source.get("created_at") is not None else source.get("timestamp")
    created_at = _format_timestamp(created_source)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    llm_provider = _first_non_empty(
        source.get("llm_provider"),
        llm_meta.get("provider"),
        llm_meta.get("llm_provider"),
        default=DEFAULT_UNKNOWN,
    )
    llm_model = _first_non_empty(
        source.get("llm_model"),
        llm_meta.get("model"),
        llm_meta.get("llm_model"),
        default=DEFAULT_UNKNOWN,
    )

    raw_warnings = source.get("factual_warnings")
    factual_warnings = [str(w).strip() for w in raw_warnings if str(w).strip()] if isinstance(raw_warnings, list) else []

    digest_text, digest_stats = _resolve_digest(source, events)
    sample_events = [_truncate_text(line, SAMPLE_EVENT_MAX_CHARS) for line in events[-MAX_SAMPLE_EVENTS:]]

    return {
        "id": batch_id,
        "label": label,
        "external": bool(external),
        "status": _first_non_empty(source.get("status"), default=DEFAULT_UNKNOWN),
        "created_at": created_at,
        "generated_at": generated_at,
        "event_count": event_count,
        "duration": round(_safe_float(source.get("duration"), 0.0), 2),
        "tokens": _safe_int(source.get("tokens"), 0),
        "verdict": verdict,
        "severity": severity,
        "response": response,
        "llm_provider": llm_provider,
        "llm_model": llm_model,
        "rag": _normalize_rag(source.get("rag")),
        "attack": _normalize_attack(source.get("attack")),
        "search": _normalize_search(source.get("search")),
        "factual_warnings": factual_warnings,
        "digest_stats": digest_stats,
        "digest_text": digest_text,
        "sample_events": sample_events,
    }


def _severity_color(verdict: str, severity: Optional[int]) -> str:
    if verdict == VERDICT_THREAT or (severity is not None and severity >= SEVERITY_HIGH_THRESHOLD):
        return "sevHigh"
    if verdict == VERDICT_SUSPICIOUS or (severity is not None and severity == SEVERITY_MID_THRESHOLD):
        return "sevMid"
    if verdict == VERDICT_SAFE or (severity is not None and severity < SEVERITY_MID_THRESHOLD):
        return "sevLow"
    return "maltraceMuted"


def _wrap_raw_line(line: str, width: int) -> List[str]:
    if not line:
        return [""]
    if len(line) <= width:
        return [line]
    chunks: List[str] = []
    remaining = line
    while len(remaining) > width:
        split_at = remaining.rfind(" ", 0, width + 1)
        if split_at <= width // 3:
            split_at = width
            chunks.append(remaining[:split_at])
            remaining = remaining[split_at:]
        else:
            chunks.append(remaining[:split_at])
            remaining = remaining[split_at + 1 :]
    if remaining:
        chunks.append(remaining)
    return chunks


def _escape_monospace_line(line: str) -> str:
    expanded = line.replace("\t", "    ")
    leading_spaces = len(expanded) - len(expanded.lstrip(" "))
    escaped_body = escape_latex(expanded[leading_spaces:])
    if leading_spaces > 0:
        return (r"\ " * leading_spaces) + escaped_body
    return escaped_body


def _render_monospace_block(lines: List[str], max_lines: int, empty_message: str) -> str:
    if not lines:
        return r"{\color{maltraceMuted}\textit{" + escape_latex(empty_message) + r"}}\par"
    truncated_count = max(0, len(lines) - max_lines)
    selected = lines[:max_lines]
    rendered_lines: List[str] = [
        r"\noindent{\color{maltraceBorder}\rule{\linewidth}{0.5pt}}\par\vspace{0.3em}",
        r"{\footnotesize\ttfamily\raggedright\setlength{\parindent}{0pt}\setlength{\parskip}{1pt}",
    ]
    for raw_line in selected:
        for wrapped in _wrap_raw_line(raw_line, MONOSPACE_WRAP_WIDTH):
            if not wrapped.strip():
                rendered_lines.append(r"\vspace{0.35em}\par")
            else:
                rendered_lines.append(r"\noindent " + _escape_monospace_line(wrapped) + r"\par")
    if truncated_count > 0:
        note = f"... ({truncated_count} additional line(s) omitted)"
        rendered_lines.append(r"\vspace{0.25em}\noindent{\color{maltraceMuted}\textit{" + escape_latex(note) + r"}}\par")
    rendered_lines.append("}")
    rendered_lines.append(r"\noindent{\color{maltraceBorder}\rule{\linewidth}{0.5pt}}\par")
    return "\n".join(rendered_lines)


def _break_long_tokens(text: str, max_token_len: int) -> str:
    parts = text.split(" ")
    normalized: List[str] = []
    for part in parts:
        if len(part) <= max_token_len:
            normalized.append(part)
            continue
        for idx in range(0, len(part), max_token_len):
            normalized.append(part[idx : idx + max_token_len])
    return " ".join(normalized)


def _render_analysis_paragraph_line(line: str) -> str:
    stripped = line.strip()
    if not stripped:
        return r"\vspace{0.45em}\par"
    match = ANALYSIS_LABEL_PATTERN.match(stripped)
    if match:
        raw_label = match.group(1).strip().strip("*_")
        raw_rest = _break_long_tokens(match.group(2).strip(), PARAGRAPH_TOKEN_MAX_CHARS)
        escaped_label = escape_latex(raw_label)
        escaped_rest = escape_latex(raw_rest)
        if escaped_rest:
            return r"\noindent\textbf{" + escaped_label + r"} " + escaped_rest + r"\par"
        return r"\noindent\textbf{" + escaped_label + r"}\par"
    safe_text = escape_latex(_break_long_tokens(stripped, PARAGRAPH_TOKEN_MAX_CHARS))
    return r"\noindent " + safe_text + r"\par"


def _collect_sensor_alerts(digest_stats: Dict[str, Any]) -> List[str]:
    alerts: List[str] = []
    lost = _safe_int(digest_stats.get("lost_events"), 0)
    if lost > 0:
        alerts.append(f"Lost telemetry events reported: {lost}.")
    auth_failures = _safe_int(digest_stats.get("auth_failures"), 0)
    if auth_failures > 0:
        alerts.append(f"Telemetry authentication failures detected: {auth_failures} frame(s).")
    silent = digest_stats.get("silent_sensors") or []
    if silent:
        alerts.append("Silent sensors (missing heartbeat in batch): " + ", ".join(str(s) for s in silent) + ".")
    sensor_health = digest_stats.get("sensor_health") or {}
    dead = [name for name, info in sensor_health.items() if info.get("dead")]
    restarted = [f"{name} ({info.get('restarts')}x)" for name, info in sensor_health.items() if _safe_int(info.get("restarts")) > 0]
    gapped = [f"{name} ({info.get('gaps')} missed)" for name, info in sensor_health.items() if _safe_int(info.get("gaps")) > 0]
    if dead:
        alerts.append("Dead sensors (process exited): " + ", ".join(dead) + ".")
    if restarted:
        alerts.append("Restarted sensors (sequence reset): " + ", ".join(restarted) + ".")
    if gapped:
        alerts.append("Heartbeat sequence gaps: " + ", ".join(gapped) + ".")
    return alerts


def _render_alert_box(title: str, items: List[str], frame_color: str, fill_tint: str) -> str:
    bullet_lines = "\n".join(r"\item\relax " + _escape_latex_safe_brackets(item) for item in items)
    return "\n".join([
        r"\vspace{0.4em}",
        rf"\begin{{tcolorbox}}[colback={fill_tint},colframe={frame_color},boxrule=0.6pt,leftrule=3pt,arc=2pt,left=8pt,right=8pt,top=6pt,bottom=6pt]",
        rf"{{\bfseries\color{{{frame_color}}}{_escape_latex_safe_brackets(title)}}}\par\vspace{{0.25em}}",
        r"\begin{itemize}[leftmargin=1.4em,itemsep=2pt,topsep=1pt,parsep=0pt]",
        bullet_lines,
        r"\end{itemize}",
        r"\end{tcolorbox}",
    ])


def _render_preamble(report_data: Dict[str, Any]) -> str:
    label = report_data["label"]
    pdf_title = _sanitize_pdf_metadata(f"MalTrace Analysis Report - {label}")
    header_label = escape_latex(label)
    generated_at = escape_latex(report_data["generated_at"])
    return "\n".join([
        r"\documentclass[10pt,a4paper]{article}",
        r"\usepackage[utf8]{inputenc}",
        r"\usepackage[T1]{fontenc}",
        r"\usepackage{lmodern}",
        r"\usepackage{textcomp}",
        r"\usepackage[a4paper,margin=1.8cm,headheight=20pt]{geometry}",
        r"\usepackage{xcolor}",
        r"\usepackage{booktabs}",
        r"\usepackage{tabularx}",
        r"\usepackage{array}",
        r"\usepackage{fancyhdr}",
        r"\usepackage{tcolorbox}",
        r"\usepackage{enumitem}",
        r"\usepackage{microtype}",
        r"\usepackage{lastpage}",
        r"\usepackage[hidelinks]{hyperref}",
        rf"\hypersetup{{pdfauthor={{MalTrace}},pdftitle={{{pdf_title}}}}}",
        "",
        r"\definecolor{maltraceCrimson}{HTML}{8B1E24}",
        r"\definecolor{maltraceDark}{HTML}{1F2328}",
        r"\definecolor{maltraceMuted}{HTML}{57606A}",
        r"\definecolor{maltraceBg}{HTML}{F6F8FA}",
        r"\definecolor{maltraceBorder}{HTML}{D0D7DE}",
        r"\definecolor{sevLow}{HTML}{1A7F37}",
        r"\definecolor{sevMid}{HTML}{9A6700}",
        r"\definecolor{sevHigh}{HTML}{CF222E}",
        "",
        r"\color{maltraceDark}",
        r"\setlength{\parindent}{0pt}",
        r"\setlength{\parskip}{4pt}",
        r"\pagestyle{fancy}",
        r"\fancyhf{}",
        r"\fancyhead[L]{\small\color{maltraceMuted}\textbf{MalTrace} Telemetry Analysis Report}",
        rf"\fancyhead[R]{{\small\color{{maltraceMuted}}{header_label}}}",
        rf"\fancyfoot[L]{{\footnotesize\color{{maltraceMuted}}Generated {generated_at}}}",
        r"\fancyfoot[R]{\footnotesize\color{maltraceMuted}Page \thepage\ of \pageref{LastPage}}",
        r"\renewcommand{\headrulewidth}{0.4pt}",
        r"\renewcommand{\footrulewidth}{0.4pt}",
        r"\renewcommand{\headrule}{\hbox to\headwidth{\color{maltraceBorder}\leaders\hrule height \headrulewidth\hfill}}",
        r"\renewcommand{\footrule}{\hbox to\headwidth{\color{maltraceBorder}\leaders\hrule height \footrulewidth\hfill}}",
        "",
        r"\newcommand{\reportsection}[1]{%",
        r"  \vspace{0.9em}%",
        r"  \noindent{\large\bfseries\color{maltraceCrimson}#1}\par%",
        r"  \vspace{0.2em}%",
        r"  \noindent{\color{maltraceBorder}\rule{\linewidth}{0.6pt}}\par%",
        r"  \vspace{0.45em}%",
        r"}",
    ])


def _render_section_executive_summary(report_data: Dict[str, Any]) -> str:
    verdict = report_data["verdict"]
    severity = report_data["severity"]
    sev_color = _severity_color(verdict, severity)
    severity_text = f"{severity} / 5" if severity is not None else "N/A"
    analysis_kind = "External Log Upload" if report_data["external"] else "Live Telemetry Batch"
    llm_label = f"{report_data['llm_provider']} / {report_data['llm_model']}"
    duration_text = f"{report_data['duration']} s"

    return "\n".join([
        r"\noindent{\LARGE\bfseries\color{maltraceCrimson}MalTrace} \hspace{0.4em} {\Large\color{maltraceDark}Security Analysis Report}\par",
        rf"\noindent{{\small\color{{maltraceMuted}}{escape_latex(report_data['label'])} -- {escape_latex(analysis_kind)}}}\par",
        r"\vspace{0.2em}\noindent{\color{maltraceCrimson}\rule{\linewidth}{1.2pt}}\par\vspace{0.6em}",
        r"\reportsection{1. Executive Summary}",
        rf"\begin{{tcolorbox}}[colback=maltraceBg,colframe={sev_color},boxrule=0.7pt,leftrule=4pt,arc=2pt,left=10pt,right=10pt,top=8pt,bottom=8pt]",
        r"\begin{tabularx}{\linewidth}{@{}l X l X@{}}",
        rf"\textbf{{Verdict:}} & {{\bfseries\large\color{{{sev_color}}}{escape_latex(verdict)}}} & \textbf{{Severity:}} & {{\bfseries\large\color{{{sev_color}}}{escape_latex(severity_text)}}} \\[4pt]",
        rf"\textbf{{Analysis Type:}} & {escape_latex(analysis_kind)} & \textbf{{Status:}} & {escape_latex(report_data['status'])} \\[2pt]",
        rf"\textbf{{Created At:}} & {escape_latex(report_data['created_at'])} & \textbf{{Events:}} & {escape_latex(report_data['event_count'])} \\[2pt]",
        rf"\textbf{{LLM Engine:}} & {escape_latex(llm_label)} & \textbf{{Duration / Tokens:}} & {escape_latex(duration_text)} / {escape_latex(report_data['tokens'])} \\",
        r"\end{tabularx}",
        r"\end{tcolorbox}",
    ])


def _render_section_telemetry(report_data: Dict[str, Any]) -> str:
    stats = report_data["digest_stats"]
    heartbeat_count = len(stats.get("heartbeat_sensors") or [])
    silent_count = len(stats.get("silent_sensors") or [])
    lines = [
        r"\reportsection{2. Telemetry Metrics \& Sensor Health}",
        r"\begin{tabularx}{\linewidth}{@{}X r X r@{}}",
        r"\toprule",
        r"\textbf{Metric} & \textbf{Value} & \textbf{Metric} & \textbf{Value} \\",
        r"\midrule",
        rf"Total Events & {escape_latex(stats['total'])} & Event Groups & {escape_latex(stats['groups'])} \\",
        rf"Parsed Events & {escape_latex(stats['parsed'])} & Baseline Events & {escape_latex(stats['in_baseline'])} \\",
        rf"Unparsed Events & {escape_latex(stats['unparsed'])} & Lost Events & {escape_latex(stats['lost_events'])} \\",
        rf"Control Noise & {escape_latex(stats['control_noise'])} & Active / Silent Sensors & {escape_latex(heartbeat_count)} / {escape_latex(silent_count)} \\",
        r"\bottomrule",
        r"\end{tabularx}",
    ]

    sensor_health = stats.get("sensor_health") or {}
    if sensor_health:
        lines.extend([
            r"\vspace{0.5em}\par",
            r"\begin{tabularx}{\linewidth}{@{}X r r r r l@{}}",
            r"\toprule",
            r"\textbf{Sensor} & \textbf{Heartbeats} & \textbf{Last Seq} & \textbf{Gaps} & \textbf{Restarts} & \textbf{State} \\",
            r"\midrule",
        ])
        for name, info in sensor_health.items():
            is_dead = bool(info.get("dead"))
            has_issue = is_dead or _safe_int(info.get("gaps")) > 0 or _safe_int(info.get("restarts")) > 0
            state_label = "DEAD" if is_dead else ("DEGRADED" if has_issue else "OK")
            state_color = "sevHigh" if is_dead else ("sevMid" if has_issue else "sevLow")
            last_seq = info.get("last_sequence")
            last_seq_str = "-" if last_seq is None else str(last_seq)
            lines.append(
                rf"{{}}{_escape_latex_safe_brackets(name)} & {escape_latex(info['heartbeats'])} & {_escape_latex_safe_brackets(last_seq_str)} & "
                rf"{escape_latex(info['gaps'])} & {escape_latex(info['restarts'])} & "
                rf"{{\bfseries\color{{{state_color}}}{state_label}}} \\"
            )
        lines.extend([r"\bottomrule", r"\end{tabularx}"])

    alerts = _collect_sensor_alerts(stats)
    if alerts:
        lines.append(_render_alert_box("Telemetry & Sensor Health Alerts", alerts, "maltraceCrimson", "maltraceCrimson!6"))
    return "\n".join(lines)


def _render_section_rag_and_attack(report_data: Dict[str, Any]) -> str:
    rag = report_data["rag"]
    attack = report_data["attack"]
    candidate_cats = ", ".join(rag["categories"]) if rag["categories"] else "None"
    lines = [
        r"\reportsection{3. RAG Context \& MITRE ATT\&CK Mapping}",
        r"\begin{tabularx}{\linewidth}{@{}l X l X@{}}",
        r"\toprule",
        r"\textbf{Field} & \textbf{Value} & \textbf{Field} & \textbf{Value} \\",
        r"\midrule",
        rf"Category & \textbf{{{escape_latex(rag['category'])}}} & Confidence & {escape_latex(rag['confidence'])} \\",
        rf"Hybrid Score & {escape_latex(rag['score'])} & Dense Similarity & {escape_latex(rag['dense_similarity'])} \\",
        rf"Candidate Categories & \multicolumn{{3}}{{p{{11.5cm}}}}{{{escape_latex(candidate_cats)}}} \\",
        r"\bottomrule",
        r"\end{tabularx}",
    ]

    if rag["hyde_degraded"]:
        lines.append(
            _render_alert_box(
                "HyDE Retrieval Degraded",
                ["HyDE query rewriting was unavailable for this analysis; RAG retrieval fell back to the raw batch digest."],
                "sevMid",
                "sevMid!8",
            )
        )

    techniques = attack["techniques"]
    version_suffix = f" (v{attack['version']})" if attack["version"] else ""
    lines.append(rf"\vspace{{0.6em}}\noindent\textbf{{MITRE ATT\&CK Techniques{escape_latex(version_suffix)}}}\par\vspace{{0.25em}}")

    if techniques:
        lines.extend([
            r"\begin{tabularx}{\linewidth}{@{}l l X l@{}}",
            r"\toprule",
            r"\textbf{ID} & \textbf{Technique} & \textbf{Tactics} & \textbf{Notes} \\",
            r"\midrule",
        ])
        for tech in techniques:
            note = f"Replaces {tech['replaces']}" if tech.get("replaces") else "-"
            lines.append(
                rf"\textbf{{{_escape_latex_safe_brackets(tech['id'])}}} & {_escape_latex_safe_brackets(tech['name'] or '-')} & "
                rf"{_escape_latex_safe_brackets(tech['tactic'] or '-')} & {_escape_latex_safe_brackets(note)} \\"
            )
        lines.extend([r"\bottomrule", r"\end{tabularx}"])
    else:
        lines.append(r"{\color{maltraceMuted}\textit{No MITRE ATT\&CK techniques mapped for this analysis.}}\par")

    dropped = attack["dropped"]
    if dropped:
        dropped_summary = "; ".join(
            f"{item['id']} ({item['reason']})" if item["reason"] else item["id"]
            for item in dropped
        )
        lines.append(
            r"\vspace{0.3em}\noindent{\footnotesize\color{maltraceMuted}\textbf{Filtered / Rejected IDs:} "
            + escape_latex(dropped_summary)
            + r"}\par"
        )
    return "\n".join(lines)


def _render_section_external_search(report_data: Dict[str, Any]) -> str:
    search = report_data["search"]
    lines = [r"\reportsection{4. External Search Enrichment}"]
    if not search["performed"]:
        note = search["note"] or DEFAULT_NO_SEARCH_NOTE
        lines.append(r"{\color{maltraceMuted}\textit{" + escape_latex(note) + r"}}\par")
        return "\n".join(lines)

    results = search["results"]
    if not results:
        terms_text = ", ".join(search["terms"]) if search["terms"] else "none"
        lines.append(
            r"{\color{maltraceMuted}\textit{External search was performed for indicators ("
            + escape_latex(terms_text)
            + r"), but no results were returned.}}\par"
        )
        return "\n".join(lines)

    lines.extend([
        r"\begin{tabularx}{\linewidth}{@{}l l X@{}}",
        r"\toprule",
        r"\textbf{Indicator} & \textbf{Type} & \textbf{Assessment \& Details} \\",
        r"\midrule",
    ])
    for item in results:
        detail_parts: List[str] = []
        if item["title"]:
            detail_parts.append(r"\textbf{" + _escape_latex_safe_brackets(_break_long_tokens(item["title"], 70)) + r"}")
        if item["snippet"]:
            detail_parts.append(_escape_latex_safe_brackets(_break_long_tokens(item["snippet"], 70)))
        if item["url"]:
            detail_parts.append(r"{\footnotesize\color{maltraceMuted}" + _escape_latex_safe_brackets(_break_long_tokens(item["url"], 70)) + r"}")
        details_cell = r" \newline ".join(detail_parts) if detail_parts else "-"
        lines.append(
            rf"{{}}{_escape_latex_safe_brackets(item['term'] or '-')} & {_escape_latex_safe_brackets(item['type'] or '-')} & {details_cell} \\"
        )
    lines.extend([r"\bottomrule", r"\end{tabularx}"])
    return "\n".join(lines)


def _render_section_llm_analysis(report_data: Dict[str, Any]) -> str:
    response = report_data["response"]
    warnings = report_data["factual_warnings"]
    lines = [r"\reportsection{5. LLM Analysis \& Factual Consistency}"]
    if not response.strip():
        lines.append(r"{\color{maltraceMuted}\textit{No LLM analysis response recorded for this batch.}}\par")
    else:
        lines.append(r"{\sloppy")
        for raw_line in response.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
            lines.append(_render_analysis_paragraph_line(raw_line))
        lines.append("}")

    if warnings:
        lines.append(
            _render_alert_box(
                "Factual Consistency Warnings (Unverified Claims)",
                warnings,
                "sevMid",
                "sevMid!8",
            )
        )
    return "\n".join(lines)


def _render_section_digest_and_events(report_data: Dict[str, Any]) -> str:
    digest_text = report_data["digest_text"]
    digest_lines = digest_text.replace("\r\n", "\n").replace("\r", "\n").split("\n") if digest_text.strip() else []
    sample_events = report_data["sample_events"]

    lines = [
        r"\reportsection{6. Batch Digest \& Event Sample}",
        r"\noindent\textbf{Aggregated Batch Digest}\par\vspace{0.25em}",
        _render_monospace_block(digest_lines, MAX_DIGEST_LINES, "No batch digest available."),
        r"\vspace{0.6em}\noindent\textbf{Recent Raw Event Sample}\par\vspace{0.25em}",
        _render_monospace_block(sample_events, MAX_SAMPLE_EVENTS, "No raw events captured."),
    ]
    return "\n".join(lines)


def render_analysis_latex(report_data: dict) -> str:
    parts = [
        _render_preamble(report_data),
        "",
        r"\begin{document}",
        _render_section_executive_summary(report_data),
        _render_section_telemetry(report_data),
        _render_section_rag_and_attack(report_data),
        _render_section_external_search(report_data),
        _render_section_llm_analysis(report_data),
        _render_section_digest_and_events(report_data),
        r"\end{document}",
        "",
    ]
    return "\n".join(parts)


def _extract_log_excerpt(log_path: str, stdout_bytes: bytes, stderr_bytes: bytes) -> str:
    content = ""
    if os.path.isfile(log_path):
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as log_file:
                content = log_file.read()
        except OSError:
            content = ""
    if not content:
        content = stdout_bytes.decode("utf-8", errors="replace") or stderr_bytes.decode("utf-8", errors="replace")
    tail_lines = content.splitlines()[-LOG_EXCERPT_LINES:]
    return "\n".join(tail_lines)


def compile_latex_to_pdf(tex_source: str, timeout_seconds: int = DEFAULT_COMPILE_TIMEOUT_SECONDS) -> bytes:
    if not isinstance(tex_source, str) or not tex_source.strip():
        raise ReportBuildError("LaTeX source is empty")
    pdflatex_bin = shutil.which("pdflatex")
    if not pdflatex_bin:
        raise ReportBuildError("pdflatex is not installed on the host")

    with tempfile.TemporaryDirectory(prefix="maltrace_pdf_") as tmpdir:
        tex_path = os.path.join(tmpdir, "report.tex")
        log_path = os.path.join(tmpdir, "report.log")
        pdf_path = os.path.join(tmpdir, "report.pdf")
        with open(tex_path, "w", encoding="utf-8") as tex_file:
            tex_file.write(tex_source)

        env = os.environ.copy()
        env["openin_any"] = "p"
        env["openout_any"] = "p"
        env["TEXMFVAR"] = os.path.join(tmpdir, "texmf-var")

        cmd = [
            pdflatex_bin,
            "-interaction=nonstopmode",
            "-halt-on-error",
            "-no-shell-escape",
            f"-output-directory={tmpdir}",
            tex_path,
        ]

        last_stdout = b""
        last_stderr = b""
        for _ in range(COMPILE_PASSES):
            try:
                result = subprocess.run(
                    cmd,
                    cwd=tmpdir,
                    env=env,
                    timeout=timeout_seconds,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                excerpt = _extract_log_excerpt(log_path, exc.stdout or b"", exc.stderr or b"")
                raise ReportBuildError("LaTeX compilation timed out", log_excerpt=excerpt) from exc
            except OSError as exc:
                raise ReportBuildError(f"Failed to execute pdflatex: {exc}") from exc

            last_stdout = result.stdout or b""
            last_stderr = result.stderr or b""
            if result.returncode != 0:
                excerpt = _extract_log_excerpt(log_path, last_stdout, last_stderr)
                raise ReportBuildError("LaTeX compilation failed", log_excerpt=excerpt)

        if not os.path.isfile(pdf_path):
            excerpt = _extract_log_excerpt(log_path, last_stdout, last_stderr)
            raise ReportBuildError("LaTeX compilation failed: PDF output missing", log_excerpt=excerpt)

        try:
            with open(pdf_path, "rb") as pdf_file:
                pdf_bytes = pdf_file.read()
        except OSError as exc:
            raise ReportBuildError(f"Failed to read generated PDF: {exc}") from exc

        if not pdf_bytes:
            excerpt = _extract_log_excerpt(log_path, last_stdout, last_stderr)
            raise ReportBuildError("LaTeX compilation failed: generated PDF is empty", log_excerpt=excerpt)
        return pdf_bytes


def build_analysis_tex(
    batch: dict,
    *,
    external: bool = False,
    llm_info: Optional[dict] = None,
) -> str:
    report_data = prepare_batch_report_data(batch, external=external, llm_info=llm_info)
    return render_analysis_latex(report_data)


def build_analysis_report(
    batch: dict,
    *,
    external: bool = False,
    llm_info: Optional[dict] = None,
    timeout_seconds: int = DEFAULT_COMPILE_TIMEOUT_SECONDS,
) -> Tuple[str, bytes]:
    tex_source = build_analysis_tex(batch, external=external, llm_info=llm_info)
    pdf_bytes = compile_latex_to_pdf(tex_source, timeout_seconds=timeout_seconds)
    return tex_source, pdf_bytes
