from dataclasses import dataclass
import threading
import time
from typing import Dict, Optional, Tuple

from android_sandbox.domain.entities import (
    ANDROID_APP_UID_MIN,
    ANDROID_SYSTEM_UID_MAP,
    ATTR_DIRECT_UID,
    ATTR_DNS_IP_CORR,
    ATTR_SNI_IP_MATCH,
)

CORRELATION_WINDOW_SECONDS = 5.0
DNS_CACHE_TTL_SECONDS = 300.0
MAX_CORRELATION_ENTRIES = 2048


class UidPackageRegistry:
    def __init__(self):
        self._lock = threading.Lock()
        self._uid_to_pkg: Dict[int, str] = dict(ANDROID_SYSTEM_UID_MAP)
        self._target_package: str = ""

    def update(self, mapping: Dict[int, str]) -> None:
        with self._lock:
            merged = dict(ANDROID_SYSTEM_UID_MAP)
            merged.update(mapping)
            self._uid_to_pkg = merged

    def set_target_package(self, package_name: str) -> None:
        with self._lock:
            self._target_package = package_name or ""

    def get_target_package(self) -> str:
        with self._lock:
            return self._target_package

    def resolve(self, uid: Optional[int]) -> Tuple[str, bool]:
        if uid is None:
            return "", False
        with self._lock:
            pkg = self._uid_to_pkg.get(uid)
            if pkg is None and uid >= ANDROID_APP_UID_MIN:
                pkg = f"u0_a{uid - ANDROID_APP_UID_MIN}"
            pkg = pkg or f"uid_{uid}"
            is_target = bool(self._target_package) and pkg == self._target_package
            return pkg, is_target

    def snapshot(self) -> Dict[int, str]:
        with self._lock:
            return dict(self._uid_to_pkg)


@dataclass(frozen=True)
class NetworkUidObservation:
    uid: int
    dst_ip: str
    dst_port: int
    pid: Optional[int] = None
    timestamp: Optional[float] = None


@dataclass(frozen=True)
class NetworkCorrelationQuery:
    dst_ip: str
    dst_port: int
    sni: str = ""
    timestamp: Optional[float] = None


@dataclass(frozen=True)
class CorrelatedNetworkAttribution:
    uid: Optional[int]
    pid: Optional[int]
    package_name: str
    domain: str
    attribution: str
    is_target: bool


class CorrelateAndroidTelemetryUseCase:
    def __init__(self, registry: UidPackageRegistry):
        self._registry = registry
        self._lock = threading.Lock()
        self._conn_by_dest: Dict[Tuple[str, int], Tuple[float, NetworkUidObservation]] = {}
        self._dns_ip_to_domain: Dict[str, Tuple[str, float]] = {}

    def record_kernel_connection(self, observation: NetworkUidObservation) -> None:
        ts = time.time() if observation.timestamp is None else observation.timestamp
        with self._lock:
            if len(self._conn_by_dest) >= MAX_CORRELATION_ENTRIES:
                self._prune_locked(ts)
            self._conn_by_dest[(observation.dst_ip, observation.dst_port)] = (ts, observation)

    def record_dns_resolution(self, domain: str, resolved_ip: str, now: Optional[float] = None) -> None:
        if not domain or not resolved_ip:
            return
        ts = time.time() if now is None else now
        with self._lock:
            if len(self._dns_ip_to_domain) >= MAX_CORRELATION_ENTRIES:
                self._prune_locked(ts)
            self._dns_ip_to_domain[resolved_ip] = (domain.rstrip("."), ts)

    def execute(self, query: NetworkCorrelationQuery) -> CorrelatedNetworkAttribution:
        ts = time.time() if query.timestamp is None else query.timestamp
        with self._lock:
            entry = self._conn_by_dest.get((query.dst_ip, query.dst_port))
            obs = entry[1] if entry is not None and abs(ts - entry[0]) <= CORRELATION_WINDOW_SECONDS else None
            dns_entry = self._dns_ip_to_domain.get(query.dst_ip)
            dns_domain = dns_entry[0] if dns_entry is not None and ts - dns_entry[1] <= DNS_CACHE_TTL_SECONDS else ""
        uid = obs.uid if obs is not None else None
        pid = obs.pid if obs is not None else None
        pkg, is_target = self._registry.resolve(uid) if uid is not None else ("", False)
        if query.sni:
            domain = query.sni
            attribution = ATTR_SNI_IP_MATCH if obs is not None else ""
        elif dns_domain:
            domain = dns_domain
            attribution = ATTR_DNS_IP_CORR if obs is not None else ""
        else:
            domain = ""
            attribution = ATTR_DIRECT_UID if obs is not None else ""
        return CorrelatedNetworkAttribution(
            uid=uid,
            pid=pid,
            package_name=pkg,
            domain=domain,
            attribution=attribution,
            is_target=is_target,
        )

    def _prune_locked(self, now: float) -> None:
        self._conn_by_dest = {
            k: v for k, v in self._conn_by_dest.items()
            if now - v[0] <= CORRELATION_WINDOW_SECONDS * 2
        }
        self._dns_ip_to_domain = {
            k: v for k, v in self._dns_ip_to_domain.items()
            if now - v[1] <= DNS_CACHE_TTL_SECONDS
        }
