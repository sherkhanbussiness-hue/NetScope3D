from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel

logger = logging.getLogger("ta.main")

# Shared contract constants (INTEGRATION_CONTRACT.md Section 1)
SCHEMA_VERSION: int = 1
SERVER_VERSION: str = "1.0.0"
DEFAULT_HOST: str = "127.0.0.1"
DEFAULT_PORT: int = 8000
BATCH_INTERVAL_MS: int = 100
MAX_BATCH_SIZE: int = 100
QUEUE_MAXSIZE: int = 10000
STATS_INTERVAL_S: int = 1
PAYLOAD_CAP_BYTES: int = 256
SEND_TIMEOUT_S: float = 2.0

PROTOCOLS: tuple[str, ...] = (
    "TCP",
    "UDP",
    "ICMP",
    "ICMPv6",
    "DNS",
    "HTTP",
    "ARP",
    "OTHER",
)

DEFAULT_CORS_ORIGINS: tuple[str, ...] = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
)

ModeLiteral = Literal["auto", "live", "simulation"]
ActualModeLiteral = Literal["live", "simulation"]


def _parse_int_env(name: str, default: int, *, min_val: int | None = None, max_val: int | None = None) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        logger.warning("Invalid integer for %s=%r; using default %d", name, raw, default)
        return default
    if min_val is not None and val < min_val:
        val = min_val
    if max_val is not None and val > max_val:
        val = max_val
    return val


@dataclass(frozen=True, slots=True)
class Settings:
    host: str
    port: int
    mode: ModeLiteral
    interface: str | None
    sim_rate_pps: int
    sim_seed: int | None
    sim_bursts: bool
    cors_origins: tuple[str, ...]
    log_level: str

    @classmethod
    def from_env(cls) -> Settings:
        host = os.environ.get("TA_HOST", DEFAULT_HOST).strip() or DEFAULT_HOST
        port = _parse_int_env("TA_PORT", DEFAULT_PORT, min_val=1, max_val=65535)

        raw_mode = os.environ.get("TA_MODE", "auto").strip().lower()
        if raw_mode in ("auto", "live", "simulation"):
            mode: ModeLiteral = raw_mode  # type: ignore[assignment]
        else:
            logger.warning("Invalid TA_MODE=%r; falling back to 'auto'", raw_mode)
            mode = "auto"

        raw_iface = os.environ.get("TA_INTERFACE")
        interface = raw_iface.strip() if raw_iface and raw_iface.strip() else None

        sim_rate_pps = _parse_int_env("TA_SIM_RATE_PPS", 20, min_val=1, max_val=5000)

        raw_seed = os.environ.get("TA_SIM_SEED")
        sim_seed: int | None = None
        if raw_seed is not None and raw_seed.strip() != "":
            try:
                sim_seed = int(raw_seed.strip())
            except ValueError:
                logger.warning("Invalid TA_SIM_SEED=%r; ignoring seed", raw_seed)

        raw_bursts = os.environ.get("TA_SIM_BURSTS", "1").strip()
        sim_bursts = raw_bursts != "0"

        extra_cors_raw = os.environ.get("TA_CORS_ORIGINS", "")
        extra_cors = [o.strip() for o in extra_cors_raw.split(",") if o.strip()]
        cors_origins = tuple(dict.fromkeys([*DEFAULT_CORS_ORIGINS, *extra_cors]))

        log_level = os.environ.get("TA_LOG_LEVEL", "INFO").strip().upper() or "INFO"

        return cls(
            host=host,
            port=port,
            mode=mode,
            interface=interface,
            sim_rate_pps=sim_rate_pps,
            sim_seed=sim_seed,
            sim_bursts=sim_bursts,
            cors_origins=cors_origins,
            log_level=log_level,
        )


class HealthResponse(BaseModel):
    status: str
    version: str
    schema_version: int
    mode: ActualModeLiteral
    source_running: bool
    uptime_seconds: float
    clients: int
    packets_total: int
    dropped_total: int
    ignored_total: int
    parse_errors_total: int
    queue_depth: int
    server_time: float


class InterfaceInfo(BaseModel):
    name: str
    description: str
    ips: list[str]
    mac: str | None
    is_default: bool
    is_simulated: bool


class InterfacesResponse(BaseModel):
    interfaces: list[InterfaceInfo]
    default: str | None
    capture_available: bool
    capture_unavailable_reason: str | None


class ModeState(BaseModel):
    mode: ActualModeLiteral
    requested_mode: ModeLiteral
    interface: str
    reason: str | None
    capture_available: bool
    source_running: bool
    sim_rate_pps: int


class ModeRequest(BaseModel):
    mode: ModeLiteral
    interface: str | None = None


class ModeResponse(ModeState):
    fallback: bool
