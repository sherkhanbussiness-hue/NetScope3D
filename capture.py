from __future__ import annotations

import asyncio
import logging
from typing import Any, Callable

from scapy.config import conf
from scapy.interfaces import get_working_ifaces
from scapy.sendrecv import AsyncSniffer

from parser import ParseResult, parse_packet

conf.verb = 0
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

logger = logging.getLogger("ta.capture")


def _iface_name(iface: Any) -> str:
    net_name = getattr(iface, "network_name", None)
    if isinstance(net_name, str) and net_name.strip():
        return net_name.strip()
    return str(getattr(iface, "name", iface))


def _iface_ips(iface: Any) -> list[str]:
    ips_attr = getattr(iface, "ips", None)
    result: list[str] = []
    if isinstance(ips_attr, dict):
        for val in ips_attr.values():
            if isinstance(val, (list, tuple, set)):
                for item in val:
                    s = str(item).strip()
                    if s and s not in result:
                        result.append(s)
            elif val:
                s = str(val).strip()
                if s and s not in result:
                    result.append(s)
    elif isinstance(ips_attr, (list, tuple, set)):
        for item in ips_attr:
            s = str(item).strip()
            if s and s not in result:
                result.append(s)
    if not result:
        single_ip = getattr(iface, "ip", None)
        if isinstance(single_ip, str) and single_ip.strip() and single_ip != "0.0.0.0":
            result.append(single_ip.strip())
    return result


def list_interfaces() -> tuple[list[dict[str, Any]], str | None]:
    """Return (interfaces_without_sim0, default_name). Never raises."""
    try:
        raw_ifaces = get_working_ifaces()
        default_obj = conf.iface
        default_name = _iface_name(default_obj) if default_obj is not None else None

        items: list[dict[str, Any]] = []
        seen_names: set[str] = set()
        found_default = False

        for iface in raw_ifaces:
            name = _iface_name(iface)
            if not name or name in seen_names or name == "sim0":
                continue
            seen_names.add(name)
            desc = getattr(iface, "description", None) or getattr(iface, "name", None) or name
            mac_raw = getattr(iface, "mac", None)
            mac = str(mac_raw).lower() if isinstance(mac_raw, str) and mac_raw.strip() else None
            is_def = default_name is not None and name == default_name
            if is_def:
                found_default = True
            items.append(
                {
                    "name": name,
                    "description": str(desc),
                    "ips": _iface_ips(iface),
                    "mac": mac,
                    "is_default": is_def,
                    "is_simulated": False,
                }
            )

        if not found_default:
            default_name = items[0]["name"] if items else None
            if items:
                items[0]["is_default"] = True

        return items, default_name
    except Exception as exc:
        logger.warning("Interface enumeration failed: %s", exc)
        return [], None


def _resolve_iface(iface: str | None) -> tuple[Any, str | None, str | None]:
    ifaces = get_working_ifaces()
    if iface is None:
        default_obj = conf.iface
        if default_obj is None and ifaces:
            default_obj = ifaces[0]
        if default_obj is None:
            return None, None, "No network interface found"
        return default_obj, _iface_name(default_obj), None

    for item in ifaces:
        cand_name = _iface_name(item)
        raw_name = str(getattr(item, "name", ""))
        if iface == cand_name or iface == raw_name:
            return item, cand_name, None
    return None, None, f"Unknown interface: {iface}"


def _format_capture_error(exc: Exception) -> str:
    if isinstance(exc, PermissionError):
        return "Permission denied (run as Administrator/root or grant CAP_NET_RAW)"
    msg = str(exc)
    lower = msg.lower()
    if any(tok in lower for tok in ("winpcap", "npcap", "libpcap", "pcap")):
        return "Packet capture driver not found (install Npcap on Windows, libpcap on Linux/macOS)"
    if isinstance(exc, OSError):
        return f"OS error opening capture device: {msg}"[:160]
    return f"{type(exc).__name__}: {msg}"[:160]


def preflight(iface: str | None) -> tuple[bool, str | None, str | None]:
    """Return (ok, reason, resolved_iface_name). Never raises."""
    try:
        resolved_obj, resolved_name, err = _resolve_iface(iface)
        if err is not None or resolved_name is None:
            return False, err or "No network interface found", None
        sock = conf.L2listen(iface=resolved_obj)
        sock.close()
        return True, None, resolved_name
    except Exception as exc:
        return False, _format_capture_error(exc), None


class CaptureSource:
    mode: str = "live"

    def __init__(
        self,
        iface: str,
        loop: asyncio.AbstractEventLoop,
        hub_ingest: Callable[[ParseResult], None],
        on_failure: Callable[[str], None],
    ) -> None:
        self.iface = iface
        self._loop = loop
        self._hub_ingest = hub_ingest
        self._on_failure = on_failure
        self._sniffer: AsyncSniffer | None = None
        self._watchdog_task: asyncio.Task[None] | None = None
        self._stopping = False

    @property
    def running(self) -> bool:
        if self._sniffer is None:
            return False
        thread = getattr(self._sniffer, "thread", None)
        return bool(getattr(self._sniffer, "running", False)) and (
            thread is None or thread.is_alive()
        )

    def _on_packet(self, pkt: Any) -> None:
        result = parse_packet(pkt, interface=self.iface, is_simulated=False)
        try:
            self._loop.call_soon_threadsafe(self._hub_ingest, result)
        except RuntimeError:
            pass

    async def start(self) -> None:
        self._stopping = False
        sniffer = AsyncSniffer(iface=self.iface, prn=self._on_packet, store=False)
        self._sniffer = sniffer
        sniffer.start()
        await asyncio.sleep(0.5)
        thread = getattr(sniffer, "thread", None)
        alive = bool(getattr(sniffer, "running", False)) and (
            thread is None or thread.is_alive()
        )
        if not alive:
            await self.stop()
            raise RuntimeError("Capture thread did not start")
        self._watchdog_task = asyncio.create_task(self._watchdog(), name="capture-watchdog")

    async def _watchdog(self) -> None:
        try:
            while not self._stopping:
                await asyncio.sleep(2.0)
                if self._stopping:
                    return
                if not self.running:
                    self._on_failure("Sniffer thread exited unexpectedly")
                    return
        except asyncio.CancelledError:
            raise

    def _safe_stop(self) -> None:
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception as exc:
                logger.debug("Sniffer stop raised: %s", exc)
            finally:
                self._sniffer = None

    async def stop(self) -> None:
        self._stopping = True
        if self._watchdog_task is not None and not self._watchdog_task.done():
            self._watchdog_task.cancel()
            try:
                await self._watchdog_task
            except asyncio.CancelledError:
                pass
        self._watchdog_task = None
        await self._loop.run_in_executor(None, self._safe_stop)
