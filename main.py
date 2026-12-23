from __future__ import annotations

import asyncio
import itertools
import json
import logging
import time
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

import capture
from models import (
    BATCH_INTERVAL_MS,
    MAX_BATCH_SIZE,
    PROTOCOLS,
    PAYLOAD_CAP_BYTES,
    QUEUE_MAXSIZE,
    SCHEMA_VERSION,
    SEND_TIMEOUT_S,
    SERVER_VERSION,
    STATS_INTERVAL_S,
    ActualModeLiteral,
    HealthResponse,
    InterfaceInfo,
    InterfacesResponse,
    ModeLiteral,
    ModeRequest,
    ModeResponse,
    ModeState,
    Settings,
)
from parser import ParseResult
from simulator import SimulationSource

settings = Settings.from_env()

logging.basicConfig(
    level=getattr(logging, settings.log_level, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("ta.main")


def _json_dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


class ConnectionManager:
    def __init__(self) -> None:
        self._clients: dict[WebSocket, asyncio.Lock] = {}

    @property
    def client_count(self) -> int:
        return len(self._clients)

    def connect(self, ws: WebSocket) -> None:
        self._clients[ws] = asyncio.Lock()

    async def disconnect(self, ws: WebSocket) -> None:
        self._clients.pop(ws, None)
        try:
            await ws.close(code=1011)
        except Exception:
            pass

    async def send_text(self, ws: WebSocket, text: str) -> None:
        lock = self._clients.get(ws)
        if lock is None:
            return
        try:
            async with lock:
                await asyncio.wait_for(ws.send_text(text), timeout=SEND_TIMEOUT_S)
        except Exception as exc:
            logger.debug("WebSocket send failed; disconnecting client: %s", exc)
            await self.disconnect(ws)

    async def broadcast_text(self, text: str) -> None:
        if not self._clients:
            return
        snapshot = list(self._clients.keys())
        await asyncio.gather(*(self.send_text(ws, text) for ws in snapshot), return_exceptions=True)

    async def close_all(self, code: int = 1001) -> None:
        snapshot = list(self._clients.keys())
        self._clients.clear()
        for ws in snapshot:
            try:
                await ws.close(code=code)
            except Exception:
                pass


class TrafficHub:
    def __init__(self) -> None:
        self.queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=QUEUE_MAXSIZE)
        self.manager = ConnectionManager()
        self.started_at = time.monotonic()
        self._ids = itertools.count(1)
        self.batch_seq = 0
        self.packets_total = 0
        self.bytes_total = 0
        self.dropped_total = 0
        self.ignored_total = 0
        self.parse_errors_total = 0
        self.protocol_counts: dict[str, int] = {proto: 0 for proto in PROTOCOLS}

    def ingest(self, result: ParseResult) -> None:
        if result.error:
            self.parse_errors_total += 1
            return
        if result.ignored or result.packet is None:
            self.ignored_total += 1
            return

        pkt_id = next(self._ids)
        packet = {"id": pkt_id, **result.packet}
        try:
            self.queue.put_nowait(packet)
            self.packets_total += 1
            self.bytes_total += int(packet["length"])
            proto = str(packet["protocol"])
            if proto in self.protocol_counts:
                self.protocol_counts[proto] += 1
            else:
                self.protocol_counts["OTHER"] += 1
        except asyncio.QueueFull:
            self.dropped_total += 1


class ModeController:
    def __init__(self, loop: asyncio.AbstractEventLoop, hub: TrafficHub, cfg: Settings) -> None:
        self._loop = loop
        self._hub = hub
        self._cfg = cfg
        self._lock = asyncio.Lock()
        self._source: SimulationSource | capture.CaptureSource | None = None

        self.mode: ActualModeLiteral = "simulation"
        self.requested_mode: ModeLiteral = cfg.mode
        self.interface: str = "sim0"
        self.reason: str | None = None
        self.capture_available: bool = False
        self.capture_unavailable_reason: str | None = None
        self._last_preflight_at: float = 0.0

    @property
    def source_running(self) -> bool:
        return self._source is not None and self._source.running

    def _update_preflight_cache(self, ok: bool, reason: str | None) -> None:
        self.capture_available = ok
        self.capture_unavailable_reason = reason
        self._last_preflight_at = time.monotonic()

    def get_cached_preflight(self) -> tuple[bool, str | None]:
        now = time.monotonic()
        if now - self._last_preflight_at > 5.0:
            ok, reason, _ = capture.preflight(None)
            self._update_preflight_cache(ok, reason)
        return self.capture_available, self.capture_unavailable_reason

    def build_status_message(self, *, fallback: bool) -> dict[str, Any]:
        return {
            "type": "status",
            "mode": self.mode,
            "requested_mode": self.requested_mode,
            "interface": self.interface,
            "reason": self.reason,
            "capture_available": self.capture_available,
            "fallback": fallback,
            "timestamp": round(time.time(), 3),
        }

    def build_mode_state(self) -> ModeState:
        return ModeState(
            mode=self.mode,
            requested_mode=self.requested_mode,
            interface=self.interface,
            reason=self.reason,
            capture_available=self.capture_available,
            source_running=self.source_running,
            sim_rate_pps=self._cfg.sim_rate_pps,
        )

    def _on_capture_failure(self, reason: str) -> None:
        def _schedule() -> None:
            asyncio.create_task(self._handle_runtime_failure(reason))

        try:
            self._loop.call_soon_threadsafe(_schedule)
        except RuntimeError:
            pass

    async def _handle_runtime_failure(self, reason: str) -> None:
        err_msg = {
            "type": "error",
            "code": "SOURCE_FAILED",
            "message": f"Capture thread stopped: {reason}. Switched to simulation.",
            "fatal": False,
        }
        await self._hub.manager.broadcast_text(_json_dumps(err_msg))
        await self.apply(self.requested_mode, None, force_sim_reason=f"Live capture unavailable: {reason}", broadcast=True)

    async def _stop_current(self) -> None:
        if self._source is not None:
            try:
                await self._source.stop()
            except Exception as exc:
                logger.warning("Error stopping current source: %s", exc)
            finally:
                self._source = None

    async def _start_simulator(self) -> None:
        sim = SimulationSource(
            loop=self._loop,
            hub_ingest=self._hub.ingest,
            rate_pps=self._cfg.sim_rate_pps,
            seed=self._cfg.sim_seed,
            bursts=self._cfg.sim_bursts,
        )
        try:
            await sim.start()
            self._source = sim
        except Exception as exc:
            logger.critical("Failed to start SimulationSource: %s", exc)
            err = {
                "type": "error",
                "code": "INTERNAL",
                "message": "Simulation source failed to start.",
                "fatal": True,
            }
            await self._hub.manager.broadcast_text(_json_dumps(err))

    async def apply(
        self,
        requested: ModeLiteral,
        interface: str | None,
        *,
        force_sim_reason: str | None = None,
        broadcast: bool = True,
    ) -> ModeResponse:
        async with self._lock:
            await self._stop_current()
            self.requested_mode = requested
            fallback = False

            if requested == "simulation" or force_sim_reason is not None:
                await self._start_simulator()
                self.mode = "simulation"
                self.interface = "sim0"
                self.reason = force_sim_reason
                if force_sim_reason is not None:
                    fallback = requested == "live"
                    self._update_preflight_cache(False, force_sim_reason)
            else:
                target_iface = interface if interface is not None else self._cfg.interface
                ok, pre_reason, resolved_name = capture.preflight(target_iface)
                self._update_preflight_cache(ok, pre_reason)

                if ok and resolved_name is not None:
                    cap = capture.CaptureSource(
                        iface=resolved_name,
                        loop=self._loop,
                        hub_ingest=self._hub.ingest,
                        on_failure=self._on_capture_failure,
                    )
                    try:
                        await cap.start()
                        self._source = cap
                        self.mode = "live"
                        self.interface = resolved_name
                        self.reason = None
                    except Exception as exc:
                        logger.warning("Live capture start failed: %s", exc)
                        ok = False
                        pre_reason = str(exc).encode("ascii", errors="replace").decode("ascii")[:160]
                        self._update_preflight_cache(False, pre_reason)

                if not ok:
                    await self._start_simulator()
                    self.mode = "simulation"
                    self.interface = "sim0"
                    if pre_reason and pre_reason.startswith("Unknown interface:"):
                        self.reason = pre_reason
                    else:
                        self.reason = f"Live capture unavailable: {pre_reason or 'capture failed'}"
                    fallback = requested == "live"

            if broadcast:
                status_msg = self.build_status_message(fallback=fallback)
                await self._hub.manager.broadcast_text(_json_dumps(status_msg))

            return ModeResponse(**self.build_mode_state().model_dump(), fallback=fallback)

    async def shutdown(self) -> None:
        async with self._lock:
            await self._stop_current()


async def _broadcaster_loop(hub: TrafficHub, controller: ModeController) -> None:
    try:
        while True:
            try:
                first = await asyncio.wait_for(hub.queue.get(), timeout=0.25)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                raise

            await asyncio.sleep(BATCH_INTERVAL_MS / 1000.0)
            batch = [first]
            while len(batch) < MAX_BATCH_SIZE:
                try:
                    batch.append(hub.queue.get_nowait())
                except asyncio.QueueEmpty:
                    break

            hub.batch_seq += 1
            msg = {
                "type": "packet_batch",
                "schema_version": SCHEMA_VERSION,
                "batch_seq": hub.batch_seq,
                "sent_at": round(time.time(), 3),
                "mode": controller.mode,
                "count": len(batch),
                "queued_remaining": hub.queue.qsize(),
                "packets": batch,
            }
            try:
                await hub.manager.broadcast_text(_json_dumps(msg))
            except Exception:
                logger.exception("Error broadcasting packet_batch")
    except asyncio.CancelledError:
        raise


async def _stats_loop(hub: TrafficHub, controller: ModeController) -> None:
    prev_packets = 0
    prev_bytes = 0
    prev_time = time.monotonic()
    try:
        while True:
            await asyncio.sleep(STATS_INTERVAL_S)
            now = time.monotonic()
            elapsed = max(0.001, now - prev_time)
            cur_packets = hub.packets_total
            cur_bytes = hub.bytes_total

            pps = round((cur_packets - prev_packets) / elapsed, 1)
            bps = round((cur_bytes - prev_bytes) / elapsed, 1)
            prev_packets = cur_packets
            prev_bytes = cur_bytes
            prev_time = now

            msg = {
                "type": "stats",
                "timestamp": round(time.time(), 3),
                "mode": controller.mode,
                "uptime_seconds": round(now - hub.started_at, 2),
                "packets_total": cur_packets,
                "bytes_total": cur_bytes,
                "packets_per_second": pps,
                "bytes_per_second": bps,
                "protocol_counts": dict(hub.protocol_counts),
                "dropped_total": hub.dropped_total,
                "ignored_total": hub.ignored_total,
                "parse_errors_total": hub.parse_errors_total,
                "queue_depth": hub.queue.qsize(),
                "clients": hub.manager.client_count,
            }
            try:
                await hub.manager.broadcast_text(_json_dumps(msg))
            except Exception:
                logger.exception("Error broadcasting stats")
    except asyncio.CancelledError:
        raise


@asynccontextmanager
async def lifespan(app: FastAPI):
    loop = asyncio.get_running_loop()
    hub = TrafficHub()
    controller = ModeController(loop, hub, settings)
    app.state.hub = hub
    app.state.controller = controller

    broadcaster_task = asyncio.create_task(_broadcaster_loop(hub, controller), name="broadcaster")
    stats_task = asyncio.create_task(_stats_loop(hub, controller), name="stats")

    await controller.apply(settings.mode, settings.interface, broadcast=False)
    if controller.mode == "live":
        logger.info("Mode: live on %s", controller.interface)
    else:
        logger.info("Mode: simulation (%s)", controller.reason or "requested")

    try:
        yield
    finally:
        broadcaster_task.cancel()
        stats_task.cancel()
        await asyncio.gather(broadcaster_task, stats_task, return_exceptions=True)
        await controller.shutdown()
        await hub.manager.close_all(code=1001)


app = FastAPI(title="Network Traffic Analyzer", version=SERVER_VERSION, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health", response_model=HealthResponse)
async def get_health() -> HealthResponse:
    hub: TrafficHub = app.state.hub
    controller: ModeController = app.state.controller
    return HealthResponse(
        status="ok",
        version=SERVER_VERSION,
        schema_version=SCHEMA_VERSION,
        mode=controller.mode,
        source_running=controller.source_running,
        uptime_seconds=round(time.monotonic() - hub.started_at, 2),
        clients=hub.manager.client_count,
        packets_total=hub.packets_total,
        dropped_total=hub.dropped_total,
        ignored_total=hub.ignored_total,
        parse_errors_total=hub.parse_errors_total,
        queue_depth=hub.queue.qsize(),
        server_time=round(time.time(), 3),
    )


@app.get("/api/interfaces", response_model=InterfacesResponse)
async def get_interfaces() -> InterfacesResponse:
    controller: ModeController = app.state.controller
    raw_items, default_name = capture.list_interfaces()
    cap_ok, cap_reason = controller.get_cached_preflight()

    interfaces = [InterfaceInfo(**item) for item in raw_items]
    interfaces.append(
        InterfaceInfo(
            name="sim0",
            description="Simulated traffic (no privileges required)",
            ips=[],
            mac=None,
            is_default=False,
            is_simulated=True,
        )
    )
    return InterfacesResponse(
        interfaces=interfaces,
        default=default_name,
        capture_available=cap_ok,
        capture_unavailable_reason=None if cap_ok else cap_reason,
    )


@app.get("/api/mode", response_model=ModeState)
async def get_mode() -> ModeState:
    controller: ModeController = app.state.controller
    return controller.build_mode_state()


@app.post("/api/mode", response_model=ModeResponse)
async def post_mode(req: ModeRequest) -> ModeResponse:
    controller: ModeController = app.state.controller
    return await controller.apply(req.mode, req.interface, broadcast=True)


@app.websocket("/ws/traffic")
async def ws_traffic(ws: WebSocket) -> None:
    hub: TrafficHub = app.state.hub
    controller: ModeController = app.state.controller
    await ws.accept()
    hub.manager.connect(ws)
    try:
        hello_msg = {
            "type": "hello",
            "schema_version": SCHEMA_VERSION,
            "server_version": SERVER_VERSION,
            "server_time": round(time.time(), 3),
            "mode": controller.mode,
            "requested_mode": controller.requested_mode,
            "interface": controller.interface,
            "reason": controller.reason,
            "batch_interval_ms": BATCH_INTERVAL_MS,
            "max_batch_size": MAX_BATCH_SIZE,
            "stats_interval_s": STATS_INTERVAL_S,
            "payload_cap_bytes": PAYLOAD_CAP_BYTES,
            "protocols": list(PROTOCOLS),
        }
        await hub.manager.send_text(ws, _json_dumps(hello_msg))
        await hub.manager.send_text(ws, _json_dumps(controller.build_status_message(fallback=False)))

        while True:
            raw = await ws.receive_text()
            try:
                msg = json.loads(raw)
            except Exception:
                logger.debug("Ignored non-JSON client frame")
                continue
            if isinstance(msg, dict) and msg.get("type") == "ping":
                pong = {
                    "type": "pong",
                    "t": msg.get("t"),
                    "server_time": round(time.time(), 3),
                }
                await hub.manager.send_text(ws, _json_dumps(pong))
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        logger.debug("WebSocket error: %s", exc)
    finally:
        await hub.manager.disconnect(ws)


def main() -> None:
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
