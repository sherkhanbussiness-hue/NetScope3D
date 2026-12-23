from __future__ import annotations

import logging
import math
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from scapy.config import conf
from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.packet import Packet

from models import PAYLOAD_CAP_BYTES

conf.verb = 0
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

logger = logging.getLogger("ta.parser")

_ETHERTYPE_NAMES: dict[int, str] = {
    0x0800: "IPv4",
    0x86DD: "IPv6",
    0x0806: "ARP",
}

_TCP_FLAG_BITS: tuple[tuple[int, str], ...] = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)

_ICMPV4_TYPES: dict[int, str] = {
    0: "echo-reply",
    3: "dest-unreachable",
    4: "source-quench",
    5: "redirect",
    8: "echo-request",
    9: "router-advertisement",
    10: "router-solicitation",
    11: "time-exceeded",
    12: "parameter-problem",
    13: "timestamp-request",
    14: "timestamp-reply",
}

_ICMPV6_TYPES: dict[int, str] = {
    1: "dest-unreachable",
    2: "packet-too-big",
    3: "time-exceeded",
    4: "parameter-problem",
    128: "echo-request",
    129: "echo-reply",
    133: "router-solicitation",
    134: "router-advertisement",
    135: "neighbor-solicitation",
    136: "neighbor-advertisement",
    137: "redirect",
}

_DNS_QTYPES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

_DNS_RCODES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

_HTTP_METHODS: tuple[bytes, ...] = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
)


@dataclass(slots=True)
class ParseResult:
    packet: dict[str, Any] | None
    ignored: bool
    error: bool


def _safe_timestamp(pkt: Packet) -> tuple[float, str]:
    raw_time = getattr(pkt, "time", None)
    try:
        ts_val = float(raw_time) if raw_time is not None else 0.0
    except (TypeError, ValueError):
        ts_val = 0.0
    if not math.isfinite(ts_val) or ts_val <= 0.0:
        ts_val = time.time()
    ts = round(ts_val, 3)
    iso = (
        datetime.fromtimestamp(ts, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )
    return ts, iso


def _frame_length(pkt: Packet) -> int:
    wl = getattr(pkt, "wirelen", None)
    if isinstance(wl, int) and wl > 0:
        return wl
    try:
        n = len(pkt)
    except Exception:
        n = 0
    return n if n > 0 else 1


def _parse_eth(pkt: Packet) -> dict[str, Any] | None:
    if not pkt.haslayer(Ether):
        return None
    eth = pkt[Ether]
    if pkt.haslayer(Dot1Q):
        ethertype = int(pkt[Dot1Q].type)
    else:
        ethertype = int(eth.type)
    return {
        "src_mac": str(eth.src).lower(),
        "dst_mac": str(eth.dst).lower(),
        "ethertype": ethertype,
        "ethertype_name": _ETHERTYPE_NAMES.get(ethertype, f"0x{ethertype:04x}"),
    }


def _decode_dns_name(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        text = val.decode("utf-8", errors="replace")
    else:
        text = str(val)
    return text.rstrip(".")


def _decode_dns_rdata(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        text = val.decode("utf-8", errors="replace")
    elif isinstance(val, list):
        parts = [
            item.decode("utf-8", errors="replace") if isinstance(item, bytes) else str(item)
            for item in val
        ]
        text = ", ".join(parts)
    else:
        text = str(val)
    return text[:120]


def _parse_dns(dns_layer: DNS) -> dict[str, Any]:
    dns_id = int(getattr(dns_layer, "id", 0) or 0)
    is_response = bool(getattr(dns_layer, "qr", 0))
    opcode = int(getattr(dns_layer, "opcode", 0) or 0)
    rcode = int(getattr(dns_layer, "rcode", 0) or 0)
    qdcount = int(getattr(dns_layer, "qdcount", 0) or 0)
    ancount = int(getattr(dns_layer, "ancount", 0) or 0)

    qname = ""
    qtype = "A"
    qd = getattr(dns_layer, "qd", None)
    if qd is not None and qdcount > 0:
        qname = _decode_dns_name(getattr(qd, "qname", None))
        qtype_num = int(getattr(qd, "qtype", 1) or 1)
        qtype = _DNS_QTYPES.get(qtype_num, f"TYPE{qtype_num}")

    rcode_name = _DNS_RCODES.get(rcode, f"RCODE{rcode}")

    answers: list[dict[str, Any]] = []
    rr = getattr(dns_layer, "an", None)
    limit = min(ancount, 8)
    while rr is not None and len(answers) < limit:
        if hasattr(rr, "rrname"):
            rr_type_num = int(getattr(rr, "type", 0) or 0)
            answers.append(
                {
                    "name": _decode_dns_name(getattr(rr, "rrname", None)),
                    "type": _DNS_QTYPES.get(rr_type_num, f"TYPE{rr_type_num}"),
                    "ttl": int(getattr(rr, "ttl", 0) or 0),
                    "rdata": _decode_dns_rdata(getattr(rr, "rdata", None)),
                }
            )
        next_rr = getattr(rr, "payload", None)
        if next_rr is None or next_rr is rr or not hasattr(next_rr, "rrname"):
            break
        rr = next_rr

    return {
        "id": dns_id,
        "is_response": is_response,
        "opcode": opcode,
        "qname": qname,
        "qtype": qtype,
        "rcode": rcode,
        "rcode_name": rcode_name,
        "answer_count": ancount,
        "answers": answers,
    }


def _parse_http(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 5:
        return None
    is_req = payload.startswith(_HTTP_METHODS)
    is_resp = payload.startswith(b"HTTP/1.")
    if not (is_req or is_resp):
        return None

    text = payload[:2048].decode("latin-1", errors="replace")
    lines = text.split("\r\n")
    if not lines:
        return None

    first_line = lines[0]
    host: str | None = None
    for line in lines[1:]:
        if line == "":
            break
        if line.lower().startswith("host:"):
            val = line.split(":", 1)[1].strip()
            host = val if val else None
            break

    if is_req:
        parts = first_line.split(" ")
        if len(parts) != 3:
            return None
        method, path, version = parts
        return {
            "kind": "request",
            "method": method,
            "path": path[:200],
            "version": version,
            "status_code": None,
            "reason": None,
            "host": host,
        }

    parts = first_line.split(" ", 2)
    if len(parts) < 2:
        return None
    version = parts[0]
    try:
        status_code = int(parts[1])
    except ValueError:
        return None
    reason_raw = parts[2].strip() if len(parts) == 3 else ""
    return {
        "kind": "response",
        "method": None,
        "path": None,
        "version": version,
        "status_code": status_code,
        "reason": reason_raw if reason_raw else None,
        "host": host,
    }


def _build_payload_fields(payload: bytes) -> tuple[int, str, str, bool]:
    payload_length = len(payload)
    cut = payload[:PAYLOAD_CAP_BYTES]
    payload_hex = cut.hex()
    payload_ascii = "".join(chr(b) if 32 <= b <= 126 else "." for b in cut)
    payload_truncated = payload_length > PAYLOAD_CAP_BYTES
    return payload_length, payload_hex, payload_ascii, payload_truncated


def _trim_payload(raw: bytes, expected: int | None) -> bytes:
    if expected is None or expected < 0:
        return raw
    return raw[:expected]


def _walk_ipv6_ext_headers(ip6: IPv6) -> tuple[int, int, Any]:
    nh = int(ip6.nh)
    layer: Any = ip6.payload
    ext_bytes = 0
    while layer is not None and layer.__class__.__name__.startswith("IPv6ExtHdr"):
        try:
            ext_len = len(bytes(layer)) - len(bytes(layer.payload))
            if ext_len > 0:
                ext_bytes += ext_len
        except Exception:
            pass
        nh = int(getattr(layer, "nh", nh))
        layer = getattr(layer, "payload", None)
    return nh, ext_bytes, layer


def _format_dns_info(dns_obj: dict[str, Any]) -> str:
    if not dns_obj["is_response"]:
        return f"Standard query 0x{dns_obj['id']:04x} {dns_obj['qtype']} {dns_obj['qname']}"
    base = (
        f"Standard query response 0x{dns_obj['id']:04x} "
        f"{dns_obj['rcode_name']} {dns_obj['qtype']} {dns_obj['qname']}"
    )
    if dns_obj["answers"]:
        return f"{base} \u2192 {dns_obj['answers'][0]['rdata']}"
    return base


def _format_http_info(http_obj: dict[str, Any]) -> str:
    if http_obj["kind"] == "request":
        base = f"{http_obj['method']} {http_obj['path']} {http_obj['version']}"
        if http_obj["host"]:
            return f"{base} (Host: {http_obj['host']})"
        return base
    reason = http_obj["reason"] or ""
    return f"{http_obj['version']} {http_obj['status_code']} {reason}".rstrip()


def parse_packet(
    pkt: Packet,
    *,
    interface: str | None,
    is_simulated: bool,
) -> ParseResult:
    """Dissect a Scapy packet into a contract-compliant dict (without 'id'). Never raises."""
    try:
        ts, ts_iso = _safe_timestamp(pkt)
        length = _frame_length(pkt)
        eth = _parse_eth(pkt)

        ip_version: int | None = None
        src_ip: str
        dst_ip: str
        src_port: int | None = None
        dst_port: int | None = None
        protocol: str = "OTHER"
        transport: str | None = None
        ttl: int | None = None
        ip_obj: dict[str, Any] | None = None
        tcp_obj: dict[str, Any] | None = None
        udp_obj: dict[str, Any] | None = None
        icmp_obj: dict[str, Any] | None = None
        arp_obj: dict[str, Any] | None = None
        dns_obj: dict[str, Any] | None = None
        http_obj: dict[str, Any] | None = None
        payload = b""
        info = ""

        if pkt.haslayer(IP):
            ip = pkt[IP]
            ip_version = 4
            src_ip = str(ip.src)
            dst_ip = str(ip.dst)
            ttl = int(ip.ttl)
            hdr_len = int(ip.ihl) * 4 if ip.ihl is not None else 20
            tot_len = int(ip.len) if ip.len is not None else len(bytes(ip))
            raw_flags = int(ip.flags)
            ip_flags: list[str] = []
            if raw_flags & 0x2:
                ip_flags.append("DF")
            if raw_flags & 0x1:
                ip_flags.append("MF")
            frag_offset = int(ip.frag) * 8
            proto_num = int(ip.proto)
            ident = int(ip.id)

            ip_obj = {
                "version": 4,
                "header_length": hdr_len,
                "total_length": tot_len,
                "identification": ident,
                "flags": ip_flags,
                "fragment_offset": frag_offset,
                "protocol_number": proto_num,
                "ttl": ttl,
                "flow_label": None,
            }

            if int(ip.frag) > 0:
                expected = (tot_len - hdr_len) if tot_len > 0 else None
                payload = _trim_payload(bytes(ip.payload), expected)
                info = f"IPv4 fragment proto={proto_num} offset={frag_offset} id={ident}"
            else:
                expected_ip_payload = (tot_len - hdr_len) if tot_len > 0 else None
                protocol, transport, src_port, dst_port, tcp_obj, udp_obj, icmp_obj, dns_obj, http_obj, payload, info = (
                    _parse_l4_and_l7(
                        pkt=pkt,
                        proto_num=proto_num,
                        ttl=ttl,
                        is_ipv6=False,
                        l3_payload=bytes(ip.payload),
                        expected_l4_and_data=expected_ip_payload,
                        icmpv6_layer=None,
                    )
                )

        elif pkt.haslayer(IPv6):
            ip6 = pkt[IPv6]
            ip_version = 6
            src_ip = str(ip6.src)
            dst_ip = str(ip6.dst)
            ttl = int(ip6.hlim)
            plen = int(ip6.plen) if ip6.plen is not None else 0
            tot_len = (plen + 40) if plen > 0 else len(bytes(ip6))
            final_nh, ext_bytes, post_ext_layer = _walk_ipv6_ext_headers(ip6)

            ip_obj = {
                "version": 6,
                "header_length": 40,
                "total_length": tot_len,
                "identification": None,
                "flags": [],
                "fragment_offset": 0,
                "protocol_number": final_nh,
                "ttl": ttl,
                "flow_label": int(ip6.fl),
            }

            expected_l4_and_data = (plen - ext_bytes) if plen > 0 else None
            l3_payload = bytes(post_ext_layer) if post_ext_layer is not None else b""
            protocol, transport, src_port, dst_port, tcp_obj, udp_obj, icmp_obj, dns_obj, http_obj, payload, info = (
                _parse_l4_and_l7(
                    pkt=pkt,
                    proto_num=final_nh,
                    ttl=ttl,
                    is_ipv6=True,
                    l3_payload=l3_payload,
                    expected_l4_and_data=expected_l4_and_data,
                    icmpv6_layer=post_ext_layer if final_nh == 58 else None,
                )
            )

        elif pkt.haslayer(ARP):
            arp = pkt[ARP]
            op = int(arp.op)
            if op == 1:
                operation = "who-has"
                info = f"Who has {arp.pdst}? Tell {arp.psrc}"
            elif op == 2:
                operation = "is-at"
                info = f"{arp.psrc} is at {str(arp.hwsrc).lower()}"
            else:
                operation = f"op-{op}"
                info = f"ARP {operation} {arp.psrc} \u2192 {arp.pdst}"

            src_ip = str(arp.psrc)
            dst_ip = str(arp.pdst)
            protocol = "ARP"
            arp_obj = {
                "operation": operation,
                "op": op,
                "hwsrc": str(arp.hwsrc).lower(),
                "hwdst": str(arp.hwdst).lower(),
                "psrc": src_ip,
                "pdst": dst_ip,
            }
            payload = b""

        else:
            return ParseResult(packet=None, ignored=True, error=False)

        payload_length, payload_hex, payload_ascii, payload_truncated = _build_payload_fields(payload)

        packet_dict: dict[str, Any] = {
            "timestamp": ts,
            "timestamp_iso": ts_iso,
            "interface": interface,
            "is_simulated": is_simulated,
            "length": length,
            "eth": eth,
            "ip_version": ip_version,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "transport": transport,
            "ttl": ttl,
            "ip": ip_obj,
            "tcp": tcp_obj,
            "udp": udp_obj,
            "icmp": icmp_obj,
            "arp": arp_obj,
            "dns": dns_obj,
            "http": http_obj,
            "payload_length": payload_length,
            "payload_hex": payload_hex,
            "payload_ascii": payload_ascii,
            "payload_truncated": payload_truncated,
            "info": info[:200],
        }
        return ParseResult(packet=packet_dict, ignored=False, error=False)
    except Exception as exc:
        logger.debug("Packet parse error: %s", exc)
        return ParseResult(packet=None, ignored=False, error=True)


def _parse_l4_and_l7(
    *,
    pkt: Packet,
    proto_num: int,
    ttl: int,
    is_ipv6: bool,
    l3_payload: bytes,
    expected_l4_and_data: int | None,
    icmpv6_layer: Any,
) -> tuple[
    str,
    str | None,
    int | None,
    int | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
    bytes,
    str,
]:
    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        sport = int(tcp.sport)
        dport = int(tcp.dport)
        flags_raw = int(tcp.flags) & 0xFF
        flags = [name for bit, name in _TCP_FLAG_BITS if flags_raw & bit]
        tcp_hdr_len = int(tcp.dataofs) * 4 if tcp.dataofs is not None else 20
        seq = int(tcp.seq)
        ack = int(tcp.ack)
        window = int(tcp.window)

        tcp_obj: dict[str, Any] = {
            "seq": seq,
            "ack": ack,
            "flags": flags,
            "flags_raw": flags_raw,
            "window": window,
            "header_length": tcp_hdr_len,
            "urgent_ptr": int(tcp.urgptr),
        }

        expected_data = (expected_l4_and_data - tcp_hdr_len) if expected_l4_and_data is not None else None
        payload = _trim_payload(bytes(tcp.payload), expected_data)

        protocol = "TCP"
        dns_obj: dict[str, Any] | None = None
        http_obj: dict[str, Any] | None = None

        if (sport in (53, 5353) or dport in (53, 5353)) and len(payload) >= 14 and pkt.haslayer(DNS):
            try:
                dns_obj = _parse_dns(pkt[DNS])
                protocol = "DNS"
            except Exception as exc:
                logger.debug("TCP DNS parse error: %s", exc)
                dns_obj = None

        if protocol == "TCP":
            http_obj = _parse_http(payload)
            if http_obj is not None:
                protocol = "HTTP"

        if protocol == "DNS" and dns_obj is not None:
            info = _format_dns_info(dns_obj)
        elif protocol == "HTTP" and http_obj is not None:
            info = _format_http_info(http_obj)
        else:
            flag_str = ", ".join(flags) if flags else "NONE"
            ack_part = f" Ack={ack}" if (flags_raw & 0x10) else ""
            info = f"{sport} \u2192 {dport} [{flag_str}] Seq={seq}{ack_part} Win={window} Len={len(payload)}"

        return protocol, "TCP", sport, dport, tcp_obj, None, None, dns_obj, http_obj, payload, info

    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        sport = int(udp.sport)
        dport = int(udp.dport)
        raw = bytes(udp.payload)
        udp_len = int(udp.len) if udp.len is not None else (8 + len(raw))
        udp_obj: dict[str, Any] = {
            "length": udp_len,
            "checksum": int(udp.chksum or 0),
        }
        expected_data = (udp_len - 8) if udp_len >= 8 else None
        payload = _trim_payload(raw, expected_data)

        protocol = "UDP"
        dns_obj = None
        if (sport in (53, 5353) or dport in (53, 5353)) and pkt.haslayer(DNS):
            try:
                dns_obj = _parse_dns(pkt[DNS])
                protocol = "DNS"
            except Exception as exc:
                logger.debug("UDP DNS parse error: %s", exc)
                dns_obj = None

        if protocol == "DNS" and dns_obj is not None:
            info = _format_dns_info(dns_obj)
        else:
            info = f"{sport} \u2192 {dport} Len={len(payload)}"

        return protocol, "UDP", sport, dport, None, udp_obj, None, dns_obj, None, payload, info

    if not is_ipv6 and pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        icmp_type = int(icmp.type)
        icmp_code = int(icmp.code)
        type_name = _ICMPV4_TYPES.get(icmp_type, f"type-{icmp_type}")
        is_echo = icmp_type in (0, 8)
        icmp_id = int(getattr(icmp, "id", 0)) if is_echo else None
        icmp_seq = int(getattr(icmp, "seq", 0)) if is_echo else None
        icmp_obj = {
            "type": icmp_type,
            "code": icmp_code,
            "type_name": type_name,
            "id": icmp_id,
            "seq": icmp_seq,
        }
        expected_data = (expected_l4_and_data - 8) if expected_l4_and_data is not None else None
        payload = _trim_payload(bytes(icmp.payload), expected_data)
        if is_echo:
            info = f"{type_name} id={icmp_id} seq={icmp_seq} ttl={ttl}"
        else:
            info = f"{type_name} (type={icmp_type}, code={icmp_code})"
        return "ICMP", "ICMP", None, None, None, None, icmp_obj, None, None, payload, info

    if is_ipv6 and proto_num == 58 and icmpv6_layer is not None:
        raw_type = getattr(icmpv6_layer, "type", None)
        if raw_type is None:
            payload = _trim_payload(l3_payload, expected_l4_and_data)
            return "OTHER", None, None, None, None, None, None, None, None, payload, "ICMPv6 (undecodable)"
        icmp_type = int(raw_type)
        icmp_code = int(getattr(icmpv6_layer, "code", 0) or 0)
        type_name = _ICMPV6_TYPES.get(icmp_type, f"type-{icmp_type}")
        is_echo = icmp_type in (128, 129)
        raw_id = getattr(icmpv6_layer, "id", None) if is_echo else None
        raw_seq = getattr(icmpv6_layer, "seq", None) if is_echo else None
        icmp_id = int(raw_id) if raw_id is not None else None
        icmp_seq = int(raw_seq) if raw_seq is not None else None
        icmp_obj = {
            "type": icmp_type,
            "code": icmp_code,
            "type_name": type_name,
            "id": icmp_id,
            "seq": icmp_seq,
        }
        inner_payload = bytes(getattr(icmpv6_layer, "payload", b""))
        expected_data = (expected_l4_and_data - 8) if expected_l4_and_data is not None else None
        payload = _trim_payload(inner_payload, expected_data)
        if is_echo:
            info = f"{type_name} id={icmp_id} seq={icmp_seq} ttl={ttl}"
        else:
            info = f"{type_name} (type={icmp_type}, code={icmp_code})"
        return "ICMPv6", "ICMPv6", None, None, None, None, icmp_obj, None, None, payload, info

    payload = _trim_payload(l3_payload, expected_l4_and_data)
    if proto_num in (1, 6, 17):
        info = f"IP protocol {proto_num} (truncated)"
    else:
        info = f"IP protocol {proto_num}"
    return "OTHER", None, None, None, None, None, None, None, None, payload, info
