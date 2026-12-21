from dataclasses import dataclass
from datetime import datetime, timezone
import ipaddress
import json
import os
import re
import socket
import struct
import threading
import time
from typing import Dict, List, Optional, Tuple

from android_sandbox.domain.entities import PROVENANCE_HOST_NET
from android_sandbox.domain.repositories import EventCallback
from android_sandbox.domain.use_cases.collect_telemetry import (
    CorrelateAndroidTelemetryUseCase,
    NetworkCorrelationQuery,
)

PCAP_MAGIC_LE = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_BE = b"\xa1\xb2\xc3\xd4"
PCAP_MAGIC_NS_LE = b"\x4d\x3c\xb2\xa1"
PCAP_MAGIC_NS_BE = b"\xa1\xb2\x3c\x4d"
PCAP_GLOBAL_HDR_LEN = 24
PCAP_PKT_HDR_LEN = 16
LINKTYPE_ETHERNET = 1
ETH_HDR_LEN = 14
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
IPPROTO_TCP = 6
IPPROTO_UDP = 17
DNS_PORT = 53
TLS_RECORD_HANDSHAKE = 0x16
TLS_HANDSHAKE_CLIENT_HELLO = 0x01
TLS_EXT_SNI = 0x0000
HEARTBEAT_INTERVAL_SECONDS = 5.0
POLL_SLEEP_SECONDS = 0.2
HTTP_REQ_RE = re.compile(rb"^(GET|POST|PUT|HEAD|DELETE|PATCH|OPTIONS)\s+([^\r\n ]+)\s+HTTP/1\.[01]\r\n")
HTTP_HOST_RE = re.compile(rb"(?im)^Host:\s*([^\r\n]+)")
GUEST_CONTROL_IPS = frozenset({"10.0.2.2", "10.0.2.3"})


@dataclass(frozen=True)
class ParsedPacketSummary:
    timestamp: float
    protocol: str
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    tcp_flags: Tuple[str, ...] = ()
    dns_queries: Tuple[str, ...] = ()
    dns_answers: Tuple[Tuple[str, str], ...] = ()
    dns_is_response: bool = False
    tls_sni: str = ""
    tls_version: str = ""
    http_host: str = ""
    http_path: str = ""


def _utc_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_dns_name(payload: bytes, offset: int, depth: int = 0) -> Tuple[str, int]:
    if depth > 8 or offset >= len(payload):
        return "", offset
    labels: List[str] = []
    pos = offset
    jumped = False
    next_offset = offset
    while pos < len(payload):
        length = payload[pos]
        if length == 0:
            pos += 1
            if not jumped:
                next_offset = pos
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(payload):
                break
            pointer = ((length & 0x3F) << 8) | payload[pos + 1]
            if not jumped:
                next_offset = pos + 2
                jumped = True
            name_rest, _ = _parse_dns_name(payload, pointer, depth + 1)
            if name_rest:
                labels.append(name_rest)
            break
        pos += 1
        if pos + length > len(payload):
            break
        labels.append(payload[pos:pos + length].decode("ascii", errors="replace"))
        pos += length
        if not jumped:
            next_offset = pos
    return ".".join(labels), next_offset


def parse_dns_payload(payload: bytes) -> Tuple[bool, Tuple[str, ...], Tuple[Tuple[str, str], ...]]:
    if len(payload) < 12:
        return False, (), ()
    _, flags, qdcount, ancount, _, _ = struct.unpack_from("!HHHHHH", payload, 0)
    is_response = bool(flags & 0x8000)
    offset = 12
    queries: List[str] = []
    for _ in range(min(qdcount, 16)):
        qname, offset = _parse_dns_name(payload, offset)
        if offset + 4 > len(payload):
            break
        offset += 4
        if qname:
            queries.append(qname.lower())
    answers: List[Tuple[str, str]] = []
    if is_response:
        for _ in range(min(ancount, 32)):
            aname, offset = _parse_dns_name(payload, offset)
            if offset + 10 > len(payload):
                break
            rtype, _, _, rdlen = struct.unpack_from("!HHIH", payload, offset)
            offset += 10
            if offset + rdlen > len(payload):
                break
            rdata = payload[offset:offset + rdlen]
            offset += rdlen
            if rtype == 1 and rdlen == 4:
                ip_str = socket.inet_ntop(socket.AF_INET, rdata)
                answers.append((aname.lower() or (queries[0] if queries else ""), ip_str))
            elif rtype == 28 and rdlen == 16:
                ip_str = socket.inet_ntop(socket.AF_INET6, rdata)
                answers.append((aname.lower() or (queries[0] if queries else ""), ip_str))
    return is_response, tuple(queries), tuple(answers)


def parse_tls_client_hello(payload: bytes) -> Tuple[str, str]:
    if len(payload) < 43 or payload[0] != TLS_RECORD_HANDSHAKE or payload[1] != 0x03:
        return "", ""
    if payload[5] != TLS_HANDSHAKE_CLIENT_HELLO:
        return "", ""
    client_ver = f"{payload[9]}.{payload[10]}"
    pos = 43
    if pos >= len(payload):
        return "", client_ver
    sid_len = payload[pos]
    pos += 1 + sid_len
    if pos + 2 > len(payload):
        return "", client_ver
    cs_len = struct.unpack_from("!H", payload, pos)[0]
    pos += 2 + cs_len
    if pos + 1 > len(payload):
        return "", client_ver
    comp_len = payload[pos]
    pos += 1 + comp_len
    if pos + 2 > len(payload):
        return "", client_ver
    ext_total = struct.unpack_from("!H", payload, pos)[0]
    pos += 2
    ext_end = min(len(payload), pos + ext_total)
    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack_from("!HH", payload, pos)
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == TLS_EXT_SNI and ext_len >= 5:
            sni_pos = pos + 2
            name_type = payload[sni_pos]
            name_len = struct.unpack_from("!H", payload, sni_pos + 1)[0]
            if name_type == 0 and sni_pos + 3 + name_len <= pos + ext_len:
                host = payload[sni_pos + 3:sni_pos + 3 + name_len].decode("ascii", errors="ignore").strip().lower()
                return host, client_ver
        pos += ext_len
    return "", client_ver


def parse_http_request(payload: bytes) -> Tuple[str, str]:
    req_match = HTTP_REQ_RE.match(payload[:512])
    if not req_match:
        return "", ""
    path = req_match.group(2).decode("ascii", errors="replace")[:128]
    host_match = HTTP_HOST_RE.search(payload[:1024])
    host = host_match.group(1).decode("ascii", errors="ignore").strip().lower() if host_match else ""
    return host, path


def _decode_tcp_flags(byte_val: int) -> Tuple[str, ...]:
    names = []
    if byte_val & 0x02:
        names.append("SYN")
    if byte_val & 0x10:
        names.append("ACK")
    if byte_val & 0x01:
        names.append("FIN")
    if byte_val & 0x04:
        names.append("RST")
    if byte_val & 0x08:
        names.append("PSH")
    return tuple(names)


def parse_ethernet_frame(frame: bytes, timestamp: float) -> Optional[ParsedPacketSummary]:
    if len(frame) < ETH_HDR_LEN + 20:
        return None
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    l3 = frame[ETH_HDR_LEN:]
    if ethertype == ETHERTYPE_IPV4:
        ihl = (l3[0] & 0x0F) * 4
        if ihl < 20 or len(l3) < ihl:
            return None
        proto_num = l3[9]
        src_ip = socket.inet_ntop(socket.AF_INET, l3[12:16])
        dst_ip = socket.inet_ntop(socket.AF_INET, l3[16:20])
        l4 = l3[ihl:]
    elif ethertype == ETHERTYPE_IPV6:
        if len(l3) < 40:
            return None
        proto_num = l3[6]
        src_ip = socket.inet_ntop(socket.AF_INET6, l3[8:24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, l3[24:40])
        l4 = l3[40:]
    else:
        return None

    if proto_num == IPPROTO_TCP and len(l4) >= 20:
        src_port, dst_port = struct.unpack_from("!HH", l4, 0)
        data_offset = ((l4[12] >> 4) & 0x0F) * 4
        tcp_flags = _decode_tcp_flags(l4[13])
        payload = l4[data_offset:] if data_offset <= len(l4) else b""
        sni, tls_ver = parse_tls_client_hello(payload)
        http_host, http_path = ("", "") if sni else parse_http_request(payload)
        return ParsedPacketSummary(
            timestamp=timestamp,
            protocol="TCP",
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
            tls_sni=sni,
            tls_version=tls_ver,
            http_host=http_host,
            http_path=http_path,
        )

    if proto_num == IPPROTO_UDP and len(l4) >= 8:
        src_port, dst_port = struct.unpack_from("!HH", l4, 0)
        payload = l4[8:]
        dns_resp = False
        dns_q: Tuple[str, ...] = ()
        dns_a: Tuple[Tuple[str, str], ...] = ()
        if src_port == DNS_PORT or dst_port == DNS_PORT:
            dns_resp, dns_q, dns_a = parse_dns_payload(payload)
        return ParsedPacketSummary(
            timestamp=timestamp,
            protocol="UDP",
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            dns_queries=dns_q,
            dns_answers=dns_a,
            dns_is_response=dns_resp,
        )
    return None


def parse_pcap_bytes(data: bytes) -> List[ParsedPacketSummary]:
    if len(data) < PCAP_GLOBAL_HDR_LEN:
        return []
    magic = data[:4]
    if magic in (PCAP_MAGIC_LE, PCAP_MAGIC_NS_LE):
        endian = "<"
    elif magic in (PCAP_MAGIC_BE, PCAP_MAGIC_NS_BE):
        endian = ">"
    else:
        return []
    ns_precision = magic in (PCAP_MAGIC_NS_LE, PCAP_MAGIC_NS_BE)
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    if linktype != LINKTYPE_ETHERNET:
        return []
    pos = PCAP_GLOBAL_HDR_LEN
    results: List[ParsedPacketSummary] = []
    while pos + PCAP_PKT_HDR_LEN <= len(data):
        ts_sec, ts_sub, incl_len, _ = struct.unpack_from(endian + "IIII", data, pos)
        pos += PCAP_PKT_HDR_LEN
        if pos + incl_len > len(data):
            break
        frame = data[pos:pos + incl_len]
        pos += incl_len
        ts = ts_sec + (ts_sub / 1_000_000_000.0 if ns_precision else ts_sub / 1_000_000.0)
        parsed = parse_ethernet_frame(frame, ts)
        if parsed is not None:
            results.append(parsed)
    return results


def _is_outbound_direction(src_ip: str, dst_ip: str) -> str:
    try:
        src = ipaddress.ip_address(src_ip)
        dst = ipaddress.ip_address(dst_ip)
        if src.is_private and not dst.is_private:
            return "outbound"
    except ValueError:
        pass
    return "outbound" if dst_ip not in GUEST_CONTROL_IPS else "inbound"


def build_network_event_json(
    packet: ParsedPacketSummary,
    packet_number: int,
    correlator: Optional[CorrelateAndroidTelemetryUseCase] = None,
) -> Optional[str]:
    if correlator is not None and packet.dns_answers:
        for domain, resolved_ip in packet.dns_answers:
            correlator.record_dns_resolution(domain, resolved_ip, now=packet.timestamp)

    domain_hint = packet.tls_sni or packet.http_host
    attrib = None
    if correlator is not None and packet.dst_port is not None:
        attrib = correlator.execute(
            NetworkCorrelationQuery(
                dst_ip=packet.dst_ip,
                dst_port=packet.dst_port,
                sni=domain_hint,
                timestamp=packet.timestamp,
            )
        )

    payload: Dict[str, object] = {
        "packet_number": packet_number,
        "timestamp": _utc_iso(packet.timestamp),
        "direction": _is_outbound_direction(packet.src_ip, packet.dst_ip),
        "provenance": PROVENANCE_HOST_NET,
        "network": {
            "protocol_name": packet.protocol,
            "src_ip": packet.src_ip,
            "dst_ip": packet.dst_ip,
        },
        "transport": {
            "src_port": packet.src_port,
            "dst_port": packet.dst_port,
            "flags": list(packet.tcp_flags),
        },
    }
    if packet.dns_queries:
        payload["dns"] = {
            "is_response": packet.dns_is_response,
            "queries": [{"name": q} for q in packet.dns_queries],
            "answers": [{"name": a[0], "ip": a[1]} for a in packet.dns_answers],
        }
    if packet.tls_sni:
        payload["tls"] = {"sni": packet.tls_sni, "version": packet.tls_version}
    if packet.http_host:
        payload["http"] = {"host": packet.http_host, "path": packet.http_path}
    if attrib is not None and (attrib.package_name or attrib.uid is not None or attrib.domain):
        payload["process"] = {
            "name": attrib.package_name,
            "pid": attrib.pid,
            "username": attrib.uid,
        }
        payload["attribution"] = attrib.attribution
        if attrib.domain and not packet.tls_sni:
            payload["correlated_domain"] = attrib.domain
    return json.dumps(payload, separators=(",", ":"))


class HostPcapCollector:
    def __init__(self, pcap_path: str, correlator: CorrelateAndroidTelemetryUseCase):
        self._pcap_path = pcap_path
        self._correlator = correlator
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._hb_seq = 0
        self._pkt_counter = 0

    def start(self, on_event: EventCallback) -> None:
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, args=(on_event,), daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _emit_heartbeat(self, on_event: EventCallback, alive: int) -> None:
        self._hb_seq += 1
        hb = json.dumps({"e": "hb", "s": "android_host_net", "q": self._hb_seq, "a": alive}, separators=(",", ":"))
        on_event("ebpf:android_host_net", hb)

    def _run(self, on_event: EventCallback) -> None:
        self._emit_heartbeat(on_event, 1)
        last_hb = time.monotonic()
        offset = 0
        endian = None
        ns_precision = False
        while not self._stop_event.is_set():
            now = time.monotonic()
            if now - last_hb >= HEARTBEAT_INTERVAL_SECONDS:
                self._emit_heartbeat(on_event, 1)
                last_hb = now
            if not os.path.isfile(self._pcap_path):
                time.sleep(POLL_SLEEP_SECONDS)
                continue
            try:
                size = os.path.getsize(self._pcap_path)
                if size <= offset:
                    time.sleep(POLL_SLEEP_SECONDS)
                    continue
                with open(self._pcap_path, "rb") as fh:
                    if endian is None:
                        if size < PCAP_GLOBAL_HDR_LEN:
                            time.sleep(POLL_SLEEP_SECONDS)
                            continue
                        hdr = fh.read(PCAP_GLOBAL_HDR_LEN)
                        magic = hdr[:4]
                        if magic in (PCAP_MAGIC_LE, PCAP_MAGIC_NS_LE):
                            endian = "<"
                        elif magic in (PCAP_MAGIC_BE, PCAP_MAGIC_NS_BE):
                            endian = ">"
                        else:
                            time.sleep(POLL_SLEEP_SECONDS)
                            continue
                        ns_precision = magic in (PCAP_MAGIC_NS_LE, PCAP_MAGIC_NS_BE)
                        offset = PCAP_GLOBAL_HDR_LEN
                    fh.seek(offset)
                    while not self._stop_event.is_set():
                        pkt_hdr = fh.read(PCAP_PKT_HDR_LEN)
                        if len(pkt_hdr) < PCAP_PKT_HDR_LEN:
                            break
                        ts_sec, ts_sub, incl_len, _ = struct.unpack(endian + "IIII", pkt_hdr)
                        frame = fh.read(incl_len)
                        if len(frame) < incl_len:
                            break
                        offset += PCAP_PKT_HDR_LEN + incl_len
                        ts = ts_sec + (ts_sub / 1_000_000_000.0 if ns_precision else ts_sub / 1_000_000.0)
                        parsed = parse_ethernet_frame(frame, ts)
                        if parsed is None:
                            continue
                        self._pkt_counter += 1
                        line = build_network_event_json(parsed, self._pkt_counter, self._correlator)
                        if line:
                            on_event("network:android_host_net", line)
            except OSError:
                time.sleep(POLL_SLEEP_SECONDS)
        self._emit_heartbeat(on_event, 0)
