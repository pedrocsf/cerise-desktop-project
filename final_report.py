from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any, Callable, Dict, List, Optional, Tuple

from batch_classification import (
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_RANK,
    ClassificationContext,
    OCSF_CONFIDENCE_IDS,
    OCSF_SEVERITY_IDS,
    SEVERITY_MAX,
    SEVERITY_MIN,
    VALID_CONFIDENCES,
    VALID_VERDICTS,
    VERDICT_SAFE,
    VERDICT_SUSPICIOUS,
    VERDICT_THREAT,
    VERDICT_UNKNOWN,
    classify_batch_response,
    severity_label_for,
)
import batch_digest
from search_enrichment import extract_search_candidates

BATCH_STATUS_COMPLETE = "complete"
FINAL_SYNTHESIS_MAX_CHARS = 18000
MAX_APPENDIX_DIGEST_LINES = 30
MAX_ANALYSIS_EXCERPT_CHARS = 900
MAX_TIMELINE_SUMMARY_CHARS = 220
MAX_PROCESS_ENTRIES = 20
MAX_PATH_ENTRIES = 25
MAX_NETWORK_IOC_ENTRIES = 25
DEFAULT_UNKNOWN = "unknown"

SYNTHESIS_MODE_LLM = "llm"
SYNTHESIS_MODE_PRESET = "demo_preset"
SYNTHESIS_MODE_DETERMINISTIC = "deterministic"
SYNTHESIS_MODE_FALLBACK = "deterministic_fallback"
SYNTHESIS_MODE_NO_FINDINGS = "no_findings"

TACTIC_KILL_CHAIN_ORDER: Tuple[str, ...] = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Stealth",
    "Defense Impairment",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)

TACTIC_RANK: Dict[str, int] = {
    name.lower(): idx for idx, name in enumerate(TACTIC_KILL_CHAIN_ORDER)
}

ANALYSIS_BODY_PATTERN = re.compile(r"\bANALYSIS\b[\s*:`_]*(.*)", re.IGNORECASE | re.DOTALL)
APPENDED_WARNING_MARKER = "\n\n\u26a0"

SYNTHESIS_HEADER_PATTERN = re.compile(
    r"^\s*(?:\*{1,2}|_{1,2}|#{1,3}\s*)?"
    r"(EXECUTIVE_SUMMARY|ATTACK_CHAIN|BEHAVIORAL_PROFILE|RECOMMENDATIONS)"
    r"(?:\*{1,2}|_{1,2})?\s*:\s*(.*)$",
    re.IGNORECASE,
)

EXCLUDED_PROCESS_KINDS = frozenset({
    batch_digest.KIND_HEARTBEAT,
    batch_digest.KIND_LOST_EVENTS,
    batch_digest.KIND_AUTH_FAILURE,
    batch_digest.KIND_BANNER,
    batch_digest.KIND_UNPARSED,
})

IGNORED_PROCESS_COMMS = frozenset({"", "-", "unknown", "systemd-resolved"})

NETWORK_IOC_KINDS = frozenset({
    batch_digest.KIND_FLOW,
    batch_digest.KIND_DNS_QUERY,
    batch_digest.KIND_DNS_RESPONSE,
    batch_digest.KIND_NETWORK_CONNECT,
    batch_digest.KIND_NET_LISTEN,
})

IGNORED_DOMAIN_SUFFIXES: Tuple[str, ...] = (
    ".in-addr.arpa",
    ".ip6.arpa",
    ".local",
)


class FinalReportError(ValueError):
    pass


@dataclass(frozen=True)
class FinalReportOptions:
    batch_ids: Optional[List[int]] = None
    include_llm: bool = True
    llm_info: Optional[Dict[str, Any]] = None
    llm_caller: Optional[Callable[[str], Tuple[Optional[str], Optional[str]]]] = None
    prompt_template: Optional[str] = None
    factual_checker: Optional[Callable[[str, str], List[str]]] = None
    preset_synthesis: Optional[str] = None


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
    cleaned = " ".join(str(text or "").split())
    if len(cleaned) <= max_chars:
        return cleaned
    if max_chars <= 3:
        return cleaned[:max_chars]
    return cleaned[: max_chars - 3] + "..."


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


def _extract_analysis_body(response: str) -> str:
    if not response:
        return ""
    match = ANALYSIS_BODY_PATTERN.search(str(response))
    body = match.group(1) if match else str(response)
    body = body.split(APPENDED_WARNING_MARKER)[0]
    return " ".join(body.split())


def select_complete_batches(
    batches: List[Dict[str, Any]],
    batch_ids: Optional[List[int]] = None,
) -> List[Dict[str, Any]]:
    complete_by_id: Dict[int, Dict[str, Any]] = {}
    for item in batches:
        if not isinstance(item, dict):
            continue
        if item.get("status") != BATCH_STATUS_COMPLETE:
            continue
        bid = _safe_int(item.get("id"), -1)
        if bid >= 0:
            complete_by_id[bid] = item

    if batch_ids is None:
        return [complete_by_id[bid] for bid in sorted(complete_by_id)]

    if not isinstance(batch_ids, list) or any(
        isinstance(item, bool) or not isinstance(item, int) for item in batch_ids
    ):
        raise FinalReportError("batch_ids must be a list of integers")

    requested = sorted(set(batch_ids))
    missing = [bid for bid in requested if bid not in complete_by_id]
    if missing:
        raise FinalReportError(f"Batches not found or not complete: {missing}")
    return [complete_by_id[bid] for bid in requested]


def compute_batches_fingerprint(
    batches: List[Dict[str, Any]],
    batch_ids: Optional[List[int]] = None,
    include_llm: bool = True,
) -> str:
    selected = select_complete_batches(batches, batch_ids=batch_ids)
    records = []
    for batch in selected:
        records.append({
            "id": batch.get("id"),
            "status": batch.get("status"),
            "response": batch.get("response") or "",
            "attack": batch.get("attack"),
            "search": batch.get("search"),
            "classification": batch.get("classification"),
        })
    payload = json.dumps(
        {"include_llm": bool(include_llm), "batches": records},
        sort_keys=True,
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _normalize_digest_stats(raw_stats: Any) -> Dict[str, Any]:
    stats = raw_stats if isinstance(raw_stats, dict) else {}
    heartbeat = stats.get("heartbeat_sensors")
    silent = stats.get("silent_sensors")
    monitor_pids = stats.get("monitor_pids")
    raw_health = stats.get("sensor_health")
    health: Dict[str, Dict[str, Any]] = {}
    if isinstance(raw_health, dict):
        for name, record in sorted(raw_health.items()):
            if not isinstance(record, dict):
                continue
            health[str(name)] = {
                "heartbeats": _safe_int(record.get("heartbeats"), 0),
                "last_sequence": record.get("last_sequence"),
                "gaps": _safe_int(record.get("gaps"), 0),
                "restarts": _safe_int(record.get("restarts"), 0),
                "dead": bool(record.get("dead", False)),
            }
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
        "monitor_pids": [_safe_int(p, -1) for p in monitor_pids if _safe_int(p, -1) > 0] if isinstance(monitor_pids, list) else [],
        "sensor_health": health,
    }


def _resolve_batch_digest(batch: Dict[str, Any], events: List[str]) -> Tuple[str, Dict[str, Any]]:
    raw_text = batch.get("digest_text")
    raw_stats = batch.get("digest_stats")
    digest_text = str(raw_text) if isinstance(raw_text, str) and raw_text.strip() else ""
    if not digest_text and events:
        try:
            computed = batch_digest.build_digest(events)
            digest_text = computed.text
            if not isinstance(raw_stats, dict) or not raw_stats:
                raw_stats = computed.stats
        except Exception:
            digest_text = ""
    return digest_text, _normalize_digest_stats(raw_stats)


def _resolve_batch_classification(
    batch: Dict[str, Any],
    response: str,
    digest_stats: Dict[str, Any],
) -> Dict[str, Any]:
    existing = batch.get("classification")
    if isinstance(existing, dict):
        verdict = str(existing.get("verdict") or "").strip().upper()
        if verdict in VALID_VERDICTS:
            raw_sev = existing.get("severity")
            severity = _safe_int(raw_sev, -1) if raw_sev is not None else None
            if severity is not None and not (SEVERITY_MIN <= severity <= SEVERITY_MAX):
                severity = None
            raw_conf = str(existing.get("confidence") or "").strip().upper()
            confidence = raw_conf if raw_conf in VALID_CONFIDENCES else CONFIDENCE_LOW
            raw_adj = existing.get("adjustments")
            adjustments = [str(a).strip() for a in raw_adj if str(a).strip()] if isinstance(raw_adj, list) else []
            return {
                "verdict": verdict,
                "severity": severity,
                "severity_label": severity_label_for(severity),
                "ocsf_severity_id": OCSF_SEVERITY_IDS.get(severity, 0),
                "confidence": confidence,
                "ocsf_confidence_id": OCSF_CONFIDENCE_IDS.get(confidence, 0),
                "adjustments": adjustments,
            }
    computed = classify_batch_response(
        response,
        ClassificationContext(
            digest_stats=digest_stats,
            rag=batch.get("rag") if isinstance(batch.get("rag"), dict) else None,
            search=batch.get("search") if isinstance(batch.get("search"), dict) else None,
            external=False,
        ),
    )
    return computed.to_dict()


def _normalize_batch_entry(batch: Dict[str, Any]) -> Dict[str, Any]:
    raw_events = batch.get("events")
    events = [str(line) for line in raw_events] if isinstance(raw_events, list) else []
    response = str(batch.get("response") or "")
    digest_text, digest_stats = _resolve_batch_digest(batch, events)
    classification = _resolve_batch_classification(batch, response, digest_stats)
    rag = batch.get("rag") if isinstance(batch.get("rag"), dict) else {}
    attack = batch.get("attack") if isinstance(batch.get("attack"), dict) else {}
    search = batch.get("search") if isinstance(batch.get("search"), dict) else {}
    timestamp_raw = batch.get("created_at") if batch.get("created_at") is not None else batch.get("timestamp")
    raw_warnings = batch.get("factual_warnings")
    warnings = [str(w).strip() for w in raw_warnings if str(w).strip()] if isinstance(raw_warnings, list) else []
    return {
        "id": _safe_int(batch.get("id"), 0),
        "timestamp_raw": timestamp_raw,
        "timestamp": _format_timestamp(timestamp_raw),
        "event_count": _safe_int(batch.get("event_count"), len(events)) if batch.get("event_count") is not None else len(events),
        "duration": round(_safe_float(batch.get("duration"), 0.0), 2),
        "tokens": _safe_int(batch.get("tokens"), 0),
        "events": events,
        "response": response,
        "analysis": _extract_analysis_body(response),
        "classification": classification,
        "rag": {
            "category": str(rag.get("category") or "UNKNOWN"),
            "confidence": str(rag.get("confidence") or "NONE"),
            "score": round(_safe_float(rag.get("score"), 0.0), 2),
            "hyde_degraded": bool(rag.get("hyde_degraded", False)),
        },
        "attack": attack,
        "search": search,
        "digest_text": digest_text,
        "digest_stats": digest_stats,
        "factual_warnings": warnings,
        "llm_provider": str(batch.get("llm_provider") or "").strip(),
        "llm_model": str(batch.get("llm_model") or "").strip(),
    }


def compute_run_classification(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = {
        VERDICT_THREAT: 0,
        VERDICT_SUSPICIOUS: 0,
        VERDICT_SAFE: 0,
        VERDICT_UNKNOWN: 0,
    }
    for entry in entries:
        verdict = entry["classification"]["verdict"]
        counts[verdict] = counts.get(verdict, 0) + 1

    if counts[VERDICT_THREAT] > 0:
        overall_verdict = VERDICT_THREAT
    elif counts[VERDICT_SUSPICIOUS] > 0:
        overall_verdict = VERDICT_SUSPICIOUS
    elif counts[VERDICT_UNKNOWN] > 0:
        overall_verdict = VERDICT_UNKNOWN
    else:
        overall_verdict = VERDICT_SAFE

    matching = [e for e in entries if e["classification"]["verdict"] == overall_verdict]
    adjustments: List[str] = []

    if overall_verdict == VERDICT_UNKNOWN:
        overall_severity = None
        overall_confidence = CONFIDENCE_LOW
    else:
        severities = [
            e["classification"]["severity"]
            for e in matching
            if e["classification"]["severity"] is not None
        ]
        overall_severity = max(severities) if severities else None
        confidences = [e["classification"]["confidence"] for e in matching]
        overall_confidence = (
            max(confidences, key=lambda c: CONFIDENCE_RANK.get(c, 0))
            if confidences
            else CONFIDENCE_LOW
        )

    any_blind = any(
        bool(e["digest_stats"]["silent_sensors"])
        or any(info.get("dead") for info in e["digest_stats"]["sensor_health"].values())
        for e in entries
    )
    if overall_verdict == VERDICT_SUSPICIOUS and any_blind and CONFIDENCE_RANK[overall_confidence] > CONFIDENCE_RANK[CONFIDENCE_LOW]:
        adjustments.append("Capped run confidence to LOW because sensor blind spots occurred during the run")
        overall_confidence = CONFIDENCE_LOW
    elif (
        overall_verdict == VERDICT_THREAT
        and any_blind
        and all(bool(e["digest_stats"]["silent_sensors"]) for e in matching)
        and CONFIDENCE_RANK[overall_confidence] > CONFIDENCE_RANK[CONFIDENCE_MEDIUM]
    ):
        adjustments.append("Capped run confidence to MEDIUM because all threat batches had silent sensors")
        overall_confidence = CONFIDENCE_MEDIUM

    return {
        "verdict": overall_verdict,
        "severity": overall_severity,
        "severity_label": severity_label_for(overall_severity),
        "ocsf_severity_id": OCSF_SEVERITY_IDS.get(overall_severity, 0),
        "confidence": overall_confidence,
        "ocsf_confidence_id": OCSF_CONFIDENCE_IDS.get(overall_confidence, 0),
        "adjustments": adjustments,
        "counts": counts,
    }


def _collect_run_monitor_pids(entries: List[Dict[str, Any]]) -> frozenset:
    pids = set()
    for entry in entries:
        for pid in entry["digest_stats"].get("monitor_pids") or []:
            if pid > 0:
                pids.add(pid)
        for line in entry["events"]:
            event = batch_digest.parse_event(line)
            if event.kind == batch_digest.KIND_BANNER and event.pid is not None:
                pids.add(event.pid)
            elif event.source == batch_digest.SOURCE_NETWORK and event.pid is not None and "supervisor.py" in line:
                pids.add(event.pid)
    return frozenset(pids)


def _is_ignored_network_domain(domain: str) -> bool:
    lowered = domain.strip().lower().rstrip(".")
    return any(lowered.endswith(suffix) for suffix in IGNORED_DOMAIN_SUFFIXES)


def consolidate_processes(
    flagged_entries: List[Dict[str, Any]],
    monitor_pids: frozenset = frozenset(),
) -> List[Dict[str, Any]]:
    records: Dict[Tuple[str, Optional[int], Optional[int]], Dict[str, Any]] = {}
    for entry in flagged_entries:
        batch_id = entry["id"]
        is_threat = entry["classification"]["verdict"] == VERDICT_THREAT
        for line in entry["events"]:
            event = batch_digest.parse_event(line)
            if event.kind in EXCLUDED_PROCESS_KINDS:
                continue
            if event.kind != batch_digest.KIND_DNS_PROC and batch_digest.is_control_noise(event, monitor_pids):
                continue
            comm = (event.comm or "").strip()
            if comm in IGNORED_PROCESS_COMMS:
                continue
            key = (comm, event.pid, event.uid)
            rec = records.get(key)
            if rec is None:
                rec = {
                    "comm": comm,
                    "pid": event.pid,
                    "uid": event.uid,
                    "batch_ids": set(),
                    "threat_batches": set(),
                    "kinds": set(),
                    "count": 0,
                }
                records[key] = rec
            rec["batch_ids"].add(batch_id)
            if is_threat:
                rec["threat_batches"].add(batch_id)
            rec["kinds"].add(event.kind)
            rec["count"] += max(1, event.count)

    ordered = sorted(
        records.values(),
        key=lambda item: (
            -len(item["threat_batches"]),
            -item["count"],
            -len(item["batch_ids"]),
            item["comm"],
            item["pid"] or 0,
        ),
    )[:MAX_PROCESS_ENTRIES]
    return [
        {
            "comm": item["comm"],
            "pid": item["pid"],
            "uid": item["uid"],
            "batch_ids": sorted(item["batch_ids"]),
            "kinds": sorted(item["kinds"]),
            "count": item["count"],
        }
        for item in ordered
    ]


def _extract_search_assessments(flagged_entries: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    reputation: Dict[str, Dict[str, Any]] = {}
    for entry in flagged_entries:
        search = entry["search"]
        if not search.get("performed"):
            continue
        raw_items = search.get("sources") if search.get("sources") is not None else search.get("results")
        if not isinstance(raw_items, list):
            continue
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            term = str(item.get("term") or item.get("indicator") or "").strip()
            if not term:
                continue
            rec = reputation.setdefault(
                term,
                {"type": str(item.get("type") or item.get("kind") or "").strip(), "titles": [], "batch_ids": set()},
            )
            title = str(item.get("title") or "").strip()
            if title and title not in rec["titles"]:
                rec["titles"].append(title)
            rec["batch_ids"].add(entry["id"])
    return reputation


def consolidate_iocs(
    flagged_entries: List[Dict[str, Any]],
    monitor_pids: frozenset = frozenset(),
) -> Dict[str, List[Dict[str, Any]]]:
    reputation = _extract_search_assessments(flagged_entries)
    network_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
    path_map: Dict[str, Dict[str, Any]] = {}

    for entry in flagged_entries:
        batch_id = entry["id"]
        is_threat = entry["classification"]["verdict"] == VERDICT_THREAT
        network_targets: List[str] = []

        for line in entry["events"]:
            event = batch_digest.parse_event(line)
            if event.kind in EXCLUDED_PROCESS_KINDS:
                continue
            if batch_digest.is_control_noise(event, monitor_pids):
                continue
            target = (event.target or "").strip()
            if event.kind in NETWORK_IOC_KINDS:
                if target:
                    if event.kind in (batch_digest.KIND_DNS_QUERY, batch_digest.KIND_DNS_RESPONSE):
                        if not _is_ignored_network_domain(target):
                            network_targets.append(target)
                    else:
                        network_targets.append(target)
            elif target and (target.startswith("/") or target.startswith("memfd:")):
                rec = path_map.setdefault(
                    target,
                    {"path": target, "batch_ids": set(), "threat_batches": set(), "kinds": set(), "count": 0},
                )
                rec["batch_ids"].add(batch_id)
                if is_threat:
                    rec["threat_batches"].add(batch_id)
                rec["kinds"].add(event.kind)
                rec["count"] += max(1, event.count)

        if network_targets:
            candidates = extract_search_candidates("\n".join(network_targets))
            for kind in ("ip", "domain"):
                for value in candidates.get(kind, []):
                    if kind == "domain" and _is_ignored_network_domain(value):
                        continue
                    key = (kind, value)
                    rec = network_map.setdefault(
                        key,
                        {"indicator": value, "type": kind, "batch_ids": set(), "reputation": ""},
                    )
                    rec["batch_ids"].add(batch_id)

    for term, rep in reputation.items():
        inferred_type = rep["type"] or ("ip" if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", term) else "domain")
        key = (inferred_type, term)
        rec = network_map.setdefault(
            key,
            {"indicator": term, "type": inferred_type, "batch_ids": set(), "reputation": ""},
        )
        rec["batch_ids"].update(rep["batch_ids"])
        rec["reputation"] = "; ".join(rep["titles"])

    network_list = sorted(
        network_map.values(),
        key=lambda item: (0 if item["reputation"] else 1, -len(item["batch_ids"]), item["type"], item["indicator"]),
    )[:MAX_NETWORK_IOC_ENTRIES]

    path_list = sorted(
        path_map.values(),
        key=lambda item: (-len(item["threat_batches"]), -item["count"], -len(item["batch_ids"]), item["path"]),
    )[:MAX_PATH_ENTRIES]

    return {
        "network": [
            {
                "indicator": item["indicator"],
                "type": item["type"],
                "batch_ids": sorted(item["batch_ids"]),
                "reputation": item["reputation"] or "External reputation not checked",
            }
            for item in network_list
        ],
        "paths": [
            {
                "path": item["path"],
                "batch_ids": sorted(item["batch_ids"]),
                "kinds": sorted(item["kinds"]),
            }
            for item in path_list
        ],
    }


def _primary_tactic_rank(tactics: List[str]) -> int:
    if not tactics:
        return len(TACTIC_KILL_CHAIN_ORDER)
    ranks = [TACTIC_RANK.get(t.lower(), len(TACTIC_KILL_CHAIN_ORDER)) for t in tactics]
    return min(ranks)


def consolidate_attack(flagged_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    by_id: Dict[str, Dict[str, Any]] = {}
    version = ""
    for entry in flagged_entries:
        attack = entry["attack"]
        if not attack:
            continue
        if not version and attack.get("version"):
            version = str(attack.get("version")).strip()
        techniques = attack.get("techniques")
        if not isinstance(techniques, list):
            continue
        for item in techniques:
            if not isinstance(item, dict):
                continue
            tid = str(item.get("id") or "").strip()
            if not tid:
                continue
            raw_tactics = item.get("tactics")
            if isinstance(raw_tactics, list):
                tactics = [str(t).strip() for t in raw_tactics if str(t).strip()]
            elif isinstance(item.get("tactic"), str) and item.get("tactic").strip():
                tactics = [item["tactic"].strip()]
            else:
                tactics = []
            rec = by_id.get(tid)
            if rec is None:
                rec = {
                    "id": tid,
                    "name": str(item.get("name") or "").strip(),
                    "tactics": tactics,
                    "url": str(item.get("url") or "").strip(),
                    "replaces": str(item.get("replaces")).strip() if item.get("replaces") else None,
                    "batch_ids": set(),
                }
                by_id[tid] = rec
            rec["batch_ids"].add(entry["id"])

    ordered = sorted(
        by_id.values(),
        key=lambda tech: (_primary_tactic_rank(tech["tactics"]), tech["id"]),
    )
    return {
        "version": version,
        "techniques": [
            {
                "id": item["id"],
                "name": item["name"],
                "tactics": item["tactics"],
                "tactic": ", ".join(item["tactics"]),
                "url": item["url"],
                "replaces": item["replaces"],
                "batch_ids": sorted(item["batch_ids"]),
            }
            for item in ordered
        ],
    }


def consolidate_telemetry_integrity(all_entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    total_events = sum(e["event_count"] for e in all_entries)
    total_parsed = sum(e["digest_stats"]["parsed"] for e in all_entries)
    total_unparsed = sum(e["digest_stats"]["unparsed"] for e in all_entries)
    total_lost = sum(e["digest_stats"]["lost_events"] for e in all_entries)
    total_auth_fail = sum(e["digest_stats"]["auth_failures"] for e in all_entries)
    hyde_degraded_batches = [e["id"] for e in all_entries if e["rag"]["hyde_degraded"]]
    unknown_batches = [
        e["id"] for e in all_entries if e["classification"]["verdict"] == VERDICT_UNKNOWN
    ]

    sensors: Dict[str, Dict[str, Any]] = {}
    for entry in all_entries:
        batch_id = entry["id"]
        stats = entry["digest_stats"]
        for silent_name in stats["silent_sensors"]:
            rec = sensors.setdefault(
                silent_name,
                {"sensor": silent_name, "first_silent_batch": None, "first_dead_batch": None, "gaps": 0, "restarts": 0},
            )
            if rec["first_silent_batch"] is None:
                rec["first_silent_batch"] = batch_id
        for name, info in stats["sensor_health"].items():
            rec = sensors.setdefault(
                name,
                {"sensor": name, "first_silent_batch": None, "first_dead_batch": None, "gaps": 0, "restarts": 0},
            )
            if info.get("dead") and rec["first_dead_batch"] is None:
                rec["first_dead_batch"] = batch_id
            rec["gaps"] += _safe_int(info.get("gaps"), 0)
            rec["restarts"] += _safe_int(info.get("restarts"), 0)

    degraded_sensors = [
        rec for rec in sorted(sensors.values(), key=lambda item: item["sensor"])
        if rec["first_silent_batch"] is not None
        or rec["first_dead_batch"] is not None
        or rec["gaps"] > 0
        or rec["restarts"] > 0
    ]

    return {
        "total_events": total_events,
        "total_parsed": total_parsed,
        "total_unparsed": total_unparsed,
        "total_lost_events": total_lost,
        "total_auth_failures": total_auth_fail,
        "hyde_degraded_batches": hyde_degraded_batches,
        "unknown_batches": unknown_batches,
        "degraded_sensors": degraded_sensors,
    }


def _batch_repetition_signature(entry: Dict[str, Any]) -> Tuple[Any, ...]:
    cls = entry["classification"]
    digest_lines = [
        line.strip()
        for line in entry["digest_text"].splitlines()
        if line.strip() and not line.strip().startswith("==") and not line.strip().startswith("Total")
    ]
    top_line = re.sub(r"\bpid=\d+\b|\bcount=\d+\b|\b\d{2}:\d{2}:\d{2}\b", "", digest_lines[0]) if digest_lines else ""
    return (cls["verdict"], cls["severity"], entry["rag"]["category"], top_line[:80])


def compact_flagged_entries_for_prompt(
    flagged_entries: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], int]:
    compacted: List[Dict[str, Any]] = []
    collapsed_count = 0
    idx = 0
    while idx < len(flagged_entries):
        current = flagged_entries[idx]
        sig = _batch_repetition_signature(current)
        run = [current]
        nxt = idx + 1
        while nxt < len(flagged_entries) and _batch_repetition_signature(flagged_entries[nxt]) == sig:
            run.append(flagged_entries[nxt])
            nxt += 1
        if len(run) <= 2:
            for item in run:
                compacted.append({
                    "entry": item,
                    "batch_ids": [item["id"]],
                    "repeat_count": 1,
                })
        else:
            collapsed_count += len(run) - 1
            compacted.append({
                "entry": run[0],
                "batch_ids": [item["id"] for item in run],
                "repeat_count": len(run),
                "last_timestamp": run[-1]["timestamp"],
            })
        idx = nxt
    return compacted, collapsed_count


def _format_batch_ids(batch_ids: List[int]) -> str:
    return ", ".join(f"#{bid}" for bid in batch_ids)


def build_synthesis_prompt(report_data: Dict[str, Any], prompt_template: str) -> str:
    cls = report_data["run_classification"]
    counts = cls["counts"]
    integrity = report_data["telemetry_integrity"]
    attack = report_data["attack"]
    iocs = report_data["iocs"]
    processes = report_data["processes"]

    overview_lines = [
        f"Overall Verdict: {cls['verdict']} | Severity: {cls['severity']} ({cls['severity_label']}) | Confidence: {cls['confidence']}",
        f"Batches analyzed: {report_data['total_batches']} (THREAT={counts['THREAT']}, SUSPICIOUS={counts['SUSPICIOUS']}, SAFE={counts['SAFE']}, UNKNOWN={counts['UNKNOWN']})",
        f"Time window: {report_data['window_start']} to {report_data['window_end']}",
        f"Telemetry totals: events={integrity['total_events']}, lost_events={integrity['total_lost_events']}, auth_failures={integrity['total_auth_failures']}, unknown_batches={integrity['unknown_batches']}",
    ]
    if integrity["degraded_sensors"]:
        sensor_notes = [
            f"{s['sensor']} (dead={s['first_dead_batch']}, silent={s['first_silent_batch']}, gaps={s['gaps']}, restarts={s['restarts']})"
            for s in integrity["degraded_sensors"]
        ]
        overview_lines.append("Degraded sensors: " + "; ".join(sensor_notes))

    ioc_lines: List[str] = []
    if processes:
        proc_summary = [
            f"{p['comm']} (pid={p['pid']}, uid={p['uid']}, batches={_format_batch_ids(p['batch_ids'])}, kinds={','.join(p['kinds'])})"
            for p in processes[:15]
        ]
        ioc_lines.append("Key processes: " + "; ".join(proc_summary))
    if iocs["network"]:
        net_summary = [
            f"{item['indicator']} [{item['type']}] batches={_format_batch_ids(item['batch_ids'])} ({item['reputation']})"
            for item in iocs["network"][:15]
        ]
        ioc_lines.append("Network indicators: " + "; ".join(net_summary))
    if iocs["paths"]:
        path_summary = [
            f"{item['path']} (batches={_format_batch_ids(item['batch_ids'])})"
            for item in iocs["paths"][:15]
        ]
        ioc_lines.append("File/memory paths: " + "; ".join(path_summary))
    if attack["techniques"]:
        att_summary = [
            f"{t['id']} {t['name']} [{t['tactic']}] (batches={_format_batch_ids(t['batch_ids'])})"
            for t in attack["techniques"][:20]
        ]
        ioc_lines.append("Validated MITRE ATT&CK: " + "; ".join(att_summary))

    compacted_lines: List[str] = []
    used_chars = 0
    for group in report_data["_compacted_flagged"]:
        entry = group["entry"]
        ec = entry["classification"]
        header_ids = (
            f"Batches #{group['batch_ids'][0]}..#{group['batch_ids'][-1]} ({group['repeat_count']} similar batches)"
            if group["repeat_count"] > 1
            else f"Batch #{entry['id']}"
        )
        block = (
            f"- {header_ids} [{entry['timestamp']}] "
            f"VERDICT={ec['verdict']} SEVERITY={ec['severity']} ({ec['severity_label']}) "
            f"CONFIDENCE={ec['confidence']} RAG={entry['rag']['category']}: "
            f"{_truncate_text(entry['analysis'], MAX_ANALYSIS_EXCERPT_CHARS)}"
        )
        if used_chars + len(block) > FINAL_SYNTHESIS_MAX_CHARS:
            compacted_lines.append("... (additional batches omitted to stay within context budget)")
            break
        compacted_lines.append(block)
        used_chars += len(block) + 1

    return prompt_template.format(
        run_overview="\n".join(overview_lines),
        consolidated_indicators="\n".join(ioc_lines) if ioc_lines else "No cross-batch indicators extracted.",
        batch_timeline="\n".join(compacted_lines) if compacted_lines else "No suspicious or threat batches.",
    )


def parse_synthesis_response(raw_text: str) -> Dict[str, Any]:
    sections: Dict[str, List[str]] = {
        "executive_summary": [],
        "attack_chain": [],
        "behavioral_profile": [],
        "recommendations": [],
    }
    current_key: Optional[str] = None
    matched_any = False

    for raw_line in str(raw_text or "").replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        match = SYNTHESIS_HEADER_PATTERN.match(raw_line)
        if match:
            current_key = match.group(1).lower()
            matched_any = True
            remainder = match.group(2).strip()
            if remainder:
                sections[current_key].append(remainder)
        elif current_key is not None:
            sections[current_key].append(raw_line.rstrip())

    if not matched_any:
        cleaned = str(raw_text or "").strip()
        return {
            "executive_summary": cleaned,
            "attack_chain": "",
            "behavioral_profile": "",
            "recommendations": "",
            "raw_text": cleaned,
        }

    return {
        "executive_summary": "\n".join(sections["executive_summary"]).strip(),
        "attack_chain": "\n".join(sections["attack_chain"]).strip(),
        "behavioral_profile": "\n".join(sections["behavioral_profile"]).strip(),
        "recommendations": "\n".join(sections["recommendations"]).strip(),
        "raw_text": str(raw_text or "").strip(),
    }


def _build_deterministic_synthesis(
    run_classification: Dict[str, Any],
    flagged_entries: List[Dict[str, Any]],
    unknown_batches: List[int],
    attack: Dict[str, Any],
    note: str,
) -> Dict[str, Any]:
    verdict = run_classification["verdict"]
    counts = run_classification["counts"]
    if not flagged_entries:
        if unknown_batches:
            summary = (
                f"No malicious or suspicious activity was confirmed across the analyzed batches, "
                f"but telemetry was degraded in {len(unknown_batches)} batch(es) ({_format_batch_ids(unknown_batches)}), "
                f"leaving the overall run verdict as UNKNOWN."
            )
        else:
            summary = (
                f"No malicious or suspicious activity was observed across {counts['SAFE']} completed batch(es). "
                f"All telemetry remained consistent with baseline or routine system behavior."
            )
        return {
            "executive_summary": summary,
            "attack_chain": "",
            "behavioral_profile": "",
            "recommendations": "No containment action required based on observed telemetry.",
            "raw_text": summary,
            "note": note,
        }

    chain_lines = []
    for entry in flagged_entries:
        ec = entry["classification"]
        chain_lines.append(
            f"- Batch #{entry['id']} ({ec['verdict']}, Severity {ec['severity']}/5 {ec['severity_label']}, "
            f"RAG: {entry['rag']['category']}): {_truncate_text(entry['analysis'], 280)}"
        )
    tech_ids = [t["id"] for t in attack["techniques"]]
    tech_part = f" Validated MITRE ATT&CK techniques: {', '.join(tech_ids)}." if tech_ids else ""
    summary = (
        f"Deterministic consolidation across {len(flagged_entries)} flagged batch(es) "
        f"({counts['THREAT']} THREAT, {counts['SUSPICIOUS']} SUSPICIOUS). "
        f"Overall run classification: {verdict} with severity {run_classification['severity']}/5 "
        f"({run_classification['severity_label']}) and {run_classification['confidence']} confidence.{tech_part}"
    )
    return {
        "executive_summary": summary,
        "attack_chain": "\n".join(chain_lines),
        "behavioral_profile": "Generated deterministically from per-batch analyses without narrative LLM synthesis.",
        "recommendations": "Review flagged batches and extracted indicators in Sections 4 and 6 for containment and forensic preservation.",
        "raw_text": summary,
        "note": note,
    }


def _build_verified_corpus(flagged_entries: List[Dict[str, Any]]) -> str:
    chunks: List[str] = []
    for entry in flagged_entries:
        chunks.append(entry["digest_text"])
        chunks.extend(dict.fromkeys(entry["events"]))
        search = entry["search"]
        if search.get("performed"):
            raw_items = search.get("sources") if search.get("sources") is not None else search.get("results")
            if isinstance(raw_items, list):
                for item in raw_items:
                    if isinstance(item, dict):
                        chunks.append(str(item.get("term") or item.get("indicator") or ""))
                        chunks.append(str(item.get("title") or ""))
                        chunks.append(str(item.get("snippet") or item.get("summary") or ""))
    return "\n".join(part for part in chunks if part)


def _resolve_llm_label(entries: List[Dict[str, Any]], llm_info: Optional[Dict[str, Any]]) -> Tuple[str, str]:
    meta = llm_info if isinstance(llm_info, dict) else {}
    provider = str(meta.get("provider") or meta.get("llm_provider") or "").strip()
    model = str(meta.get("model") or meta.get("llm_model") or "").strip()
    if not provider:
        for entry in reversed(entries):
            if entry["llm_provider"]:
                provider = entry["llm_provider"]
                break
    if not model:
        for entry in reversed(entries):
            if entry["llm_model"]:
                model = entry["llm_model"]
                break
    return provider or DEFAULT_UNKNOWN, model or DEFAULT_UNKNOWN


def build_final_report_data(
    batches: List[Dict[str, Any]],
    options: Optional[FinalReportOptions] = None,
) -> Dict[str, Any]:
    opts = options if options is not None else FinalReportOptions()
    selected = select_complete_batches(batches, batch_ids=opts.batch_ids)
    if not selected:
        raise FinalReportError("No completed batches available to build a session report")

    entries = [_normalize_batch_entry(batch) for batch in selected]
    flagged_entries = [
        entry for entry in entries
        if entry["classification"]["verdict"] in (VERDICT_THREAT, VERDICT_SUSPICIOUS)
    ]
    timeline_entries = [
        entry for entry in entries
        if entry["classification"]["verdict"] in (VERDICT_THREAT, VERDICT_SUSPICIOUS, VERDICT_UNKNOWN)
    ]

    run_classification = compute_run_classification(entries)
    monitor_pids = _collect_run_monitor_pids(entries)
    processes = consolidate_processes(flagged_entries, monitor_pids=monitor_pids)
    iocs = consolidate_iocs(flagged_entries, monitor_pids=monitor_pids)
    attack = consolidate_attack(flagged_entries)
    telemetry_integrity = consolidate_telemetry_integrity(entries)
    compacted_flagged, collapsed_repetitions = compact_flagged_entries_for_prompt(flagged_entries)
    llm_provider, llm_model = _resolve_llm_label(entries, opts.llm_info)

    timeline = [
        {
            "id": entry["id"],
            "timestamp": entry["timestamp"],
            "verdict": entry["classification"]["verdict"],
            "severity": entry["classification"]["severity"],
            "severity_label": entry["classification"]["severity_label"],
            "confidence": entry["classification"]["confidence"],
            "rag_category": entry["rag"]["category"],
            "summary": _truncate_text(entry["analysis"], MAX_TIMELINE_SUMMARY_CHARS),
        }
        for entry in timeline_entries
    ]

    appendix = [
        {
            "id": entry["id"],
            "timestamp": entry["timestamp"],
            "verdict": entry["classification"]["verdict"],
            "severity": entry["classification"]["severity"],
            "severity_label": entry["classification"]["severity_label"],
            "confidence": entry["classification"]["confidence"],
            "rag_category": entry["rag"]["category"],
            "rag_confidence": entry["rag"]["confidence"],
            "analysis": entry["analysis"],
            "digest_lines": entry["digest_text"].splitlines()[:MAX_APPENDIX_DIGEST_LINES] if entry["digest_text"].strip() else [],
            "factual_warnings": entry["factual_warnings"],
        }
        for entry in flagged_entries
    ]

    report_data: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "window_start": entries[0]["timestamp"],
        "window_end": entries[-1]["timestamp"],
        "total_batches": len(entries),
        "included_batch_ids": [entry["id"] for entry in entries],
        "flagged_batch_ids": [entry["id"] for entry in flagged_entries],
        "collapsed_repetitions": collapsed_repetitions,
        "llm_provider": llm_provider,
        "llm_model": llm_model,
        "run_classification": run_classification,
        "timeline": timeline,
        "processes": processes,
        "iocs": iocs,
        "attack": attack,
        "telemetry_integrity": telemetry_integrity,
        "appendix": appendix,
        "synthesis_mode": SYNTHESIS_MODE_DETERMINISTIC,
        "synthesis": {},
        "synthesis_factual_warnings": [],
        "_compacted_flagged": compacted_flagged,
    }

    if not flagged_entries:
        report_data["synthesis_mode"] = SYNTHESIS_MODE_NO_FINDINGS
        report_data["synthesis"] = _build_deterministic_synthesis(
            run_classification,
            flagged_entries,
            telemetry_integrity["unknown_batches"],
            attack,
            note="No suspicious or threat batches were observed; LLM synthesis was skipped.",
        )
    elif opts.preset_synthesis and opts.include_llm:
        parsed = parse_synthesis_response(opts.preset_synthesis)
        parsed["note"] = "Pre-generated demo synthesis for consolidated run preview."
        report_data["synthesis_mode"] = SYNTHESIS_MODE_PRESET
        report_data["synthesis"] = parsed
        if opts.factual_checker is not None:
            corpus = _build_verified_corpus(flagged_entries)
            report_data["synthesis_factual_warnings"] = opts.factual_checker(corpus, parsed["raw_text"])
    elif opts.include_llm and opts.llm_caller is not None and opts.prompt_template:
        prompt = build_synthesis_prompt(report_data, opts.prompt_template)
        llm_text, llm_error = opts.llm_caller(prompt)
        if llm_text and str(llm_text).strip():
            parsed = parse_synthesis_response(str(llm_text))
            parsed["note"] = ""
            report_data["synthesis_mode"] = SYNTHESIS_MODE_LLM
            report_data["synthesis"] = parsed
            if opts.factual_checker is not None:
                corpus = _build_verified_corpus(flagged_entries)
                report_data["synthesis_factual_warnings"] = opts.factual_checker(corpus, parsed["raw_text"])
        else:
            reason = str(llm_error or "empty LLM response").strip()
            report_data["synthesis_mode"] = SYNTHESIS_MODE_FALLBACK
            report_data["synthesis"] = _build_deterministic_synthesis(
                run_classification,
                flagged_entries,
                telemetry_integrity["unknown_batches"],
                attack,
                note=f"LLM narrative synthesis unavailable ({reason}); fell back to deterministic consolidation.",
            )
    else:
        report_data["synthesis_mode"] = SYNTHESIS_MODE_DETERMINISTIC
        report_data["synthesis"] = _build_deterministic_synthesis(
            run_classification,
            flagged_entries,
            telemetry_integrity["unknown_batches"],
            attack,
            note="Generated in deterministic-only mode (LLM narrative synthesis skipped by request).",
        )

    report_data.pop("_compacted_flagged", None)
    return report_data
