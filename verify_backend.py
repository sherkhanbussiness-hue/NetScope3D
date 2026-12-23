from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Any

from websockets.asyncio.client import connect

PROTOCOLS = ["TCP", "UDP", "ICMP", "ICMPv6", "DNS", "HTTP", "ARP", "OTHER"]

REQUIRED_PACKET_KEYS = {
    "id",
    "timestamp",
    "timestamp_iso",
    "interface",
    "is_simulated",
    "length",
    "eth",
    "ip_version",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "transport",
    "ttl",
    "ip",
    "tcp",
    "udp",
    "icmp",
    "arp",
    "dns",
    "http",
    "payload_length",
    "payload_hex",
    "payload_ascii",
    "payload_truncated",
    "info",
}


def _http_json(url: str, method: str = "GET", body: dict[str, Any] | None = None) -> tuple[int, Any]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def _validate_packet(pkt: dict[str, Any]) -> None:
    keys = set(pkt.keys())
    missing = REQUIRED_PACKET_KEYS - keys
    extra = keys - REQUIRED_PACKET_KEYS
    assert not missing, f"Missing keys: {sorted(missing)}"
    assert not extra, f"Extra keys: {sorted(extra)}"

    assert isinstance(pkt["id"], int) and pkt["id"] >= 1
    assert isinstance(pkt["timestamp"], (int, float))
    assert isinstance(pkt["timestamp_iso"], str) and pkt["timestamp_iso"].endswith("Z")
    assert isinstance(pkt["is_simulated"], bool)
    assert isinstance(pkt["length"], int) and pkt["length"] >= 1
    assert isinstance(pkt["src_ip"], str) and pkt["src_ip"] != ""
    assert isinstance(pkt["dst_ip"], str) and pkt["dst_ip"] != ""
    assert pkt["protocol"] in PROTOCOLS, f"Invalid protocol {pkt['protocol']!r}"

    plen = pkt["payload_length"]
    phex = pkt["payload_hex"]
    pascii = pkt["payload_ascii"]
    assert isinstance(plen, int) and plen >= 0
    assert isinstance(phex, str)
    assert isinstance(pascii, str)
    assert len(phex) == 2 * min(plen, 256), "payload_hex length mismatch"
    bytes.fromhex(phex)
    assert len(pascii) == len(phex) // 2, "payload_ascii length mismatch"
    assert pkt["payload_truncated"] is (plen > 256)
    assert isinstance(pkt["info"], str) and len(pkt["info"]) <= 200

    if pkt["protocol"] == "ARP":
        assert pkt["ip_version"] is None
        assert pkt["ip"] is None
        assert pkt["ttl"] is None
        assert pkt["arp"] is not None
    else:
        assert pkt["ip_version"] in (4, 6)
        assert pkt["ip"] is not None
        assert isinstance(pkt["ttl"], int)
        assert pkt["arp"] is None

    if pkt["transport"] == "TCP":
        assert pkt["tcp"] is not None
        assert isinstance(pkt["src_port"], int)
        assert isinstance(pkt["dst_port"], int)
    else:
        assert pkt["tcp"] is None

    if pkt["transport"] == "UDP":
        assert pkt["udp"] is not None
        assert isinstance(pkt["src_port"], int)
        assert isinstance(pkt["dst_port"], int)
    else:
        assert pkt["udp"] is None

    if pkt["transport"] in ("ICMP", "ICMPv6"):
        assert pkt["icmp"] is not None
    else:
        assert pkt["icmp"] is None

    if pkt["protocol"] == "DNS":
        assert pkt["dns"] is not None
    else:
        assert pkt["dns"] is None

    if pkt["protocol"] == "HTTP":
        assert pkt["http"] is not None
    else:
        assert pkt["http"] is None


async def _verify_ws(ws_url: str) -> list[tuple[str, bool, str]]:
    results: list[tuple[str, bool, str]] = []
    async with connect(ws_url, open_timeout=5) as ws:
        hello_raw = await asyncio.wait_for(ws.recv(), timeout=2.0)
        hello = json.loads(hello_raw)
        ok_hello = hello.get("type") == "hello" and hello.get("schema_version") == 1
        results.append(("ws_hello", ok_hello, f"type={hello.get('type')}"))

        status_raw = await asyncio.wait_for(ws.recv(), timeout=2.0)
        status = json.loads(status_raw)
        results.append(("ws_status", status.get("type") == "status", f"mode={status.get('mode')}"))

        batches_seen = 0
        packets_validated = 0
        saw_stats = False
        saw_pong = False
        ping_t = int(time.time() * 1000)
        await ws.send(json.dumps({"type": "ping", "t": ping_t}))

        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and (batches_seen < 3 or not saw_stats or not saw_pong):
            raw = await asyncio.wait_for(ws.recv(), timeout=3.0)
            msg = json.loads(raw)
            mtype = msg.get("type")
            if mtype == "packet_batch":
                batches_seen += 1
                pkts = msg.get("packets", [])
                assert msg.get("count") == len(pkts), "batch count mismatch"
                assert 1 <= len(pkts) <= 100, "invalid batch size"
                if batches_seen <= 3:
                    for pkt in pkts:
                        _validate_packet(pkt)
                        packets_validated += 1
            elif mtype == "stats":
                pcounts = msg.get("protocol_counts", {})
                if all(k in pcounts for k in PROTOCOLS):
                    saw_stats = True
            elif mtype == "pong":
                if msg.get("t") == ping_t:
                    saw_pong = True

        results.append(("ws_packet_batches", batches_seen >= 1, f"batches={batches_seen} packets={packets_validated}"))
        results.append(("ws_stats", saw_stats, "all 8 protocol keys present" if saw_stats else "missing stats"))
        results.append(("ws_ping_pong", saw_pong, f"t={ping_t}" if saw_pong else "no matching pong"))
    return results


def main() -> int:
    rest_base = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("TA_REST_URL", "http://127.0.0.1:8000")
    ws_url = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("TA_WS_URL", "ws://127.0.0.1:8000/ws/traffic")

    checks: list[tuple[str, bool, str]] = []

    try:
        code, health = _http_json(f"{rest_base}/api/health")
        checks.append(("rest_health", code == 200 and health.get("status") == "ok", f"code={code}"))
    except Exception as exc:
        checks.append(("rest_health", False, str(exc)))

    try:
        code, ifaces = _http_json(f"{rest_base}/api/interfaces")
        items = ifaces.get("interfaces", [])
        ok = code == 200 and len(items) >= 1 and items[-1].get("name") == "sim0"
        checks.append(("rest_interfaces", ok, f"count={len(items)}"))
    except Exception as exc:
        checks.append(("rest_interfaces", False, str(exc)))

    try:
        code, mode = _http_json(f"{rest_base}/api/mode")
        checks.append(("rest_mode_get", code == 200 and "mode" in mode, f"mode={mode.get('mode')}"))
    except Exception as exc:
        checks.append(("rest_mode_get", False, str(exc)))

    try:
        code, mode_res = _http_json(f"{rest_base}/api/mode", method="POST", body={"mode": "simulation"})
        ok = code == 200 and mode_res.get("mode") == "simulation" and mode_res.get("fallback") is False
        checks.append(("rest_mode_post_sim", ok, f"code={code}"))
    except Exception as exc:
        checks.append(("rest_mode_post_sim", False, str(exc)))

    try:
        code, _ = _http_json(f"{rest_base}/api/mode", method="POST", body={"mode": "banana"})
        checks.append(("rest_mode_post_422", code == 422, f"code={code}"))
    except Exception as exc:
        checks.append(("rest_mode_post_422", False, str(exc)))

    try:
        ws_checks = asyncio.run(_verify_ws(ws_url))
        checks.extend(ws_checks)
    except Exception as exc:
        checks.append(("ws_suite", False, str(exc)))

    failed = 0
    for name, ok, detail in checks:
        status_str = "PASS" if ok else "FAIL"
        print(f"{status_str} {name}: {detail}")
        if not ok:
            failed += 1

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
