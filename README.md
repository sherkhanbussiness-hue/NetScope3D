# Real-Time Network Traffic Analyzer (NetScope 3D)

A full-stack, real-time 3D network traffic analyzer built with **Python (FastAPI + Scapy)** and **Three.js (Vite + Vanilla JS)**. It captures live packets from a network interface—or automatically falls back to a deterministic Scapy-based **Simulation Mode** when administrator/root privileges or packet drivers (Npcap/libpcap) are unavailable—dissects every packet layer by layer from Ethernet (Layer 2) through DNS/HTTP (Layer 7), and streams batched telemetry over WebSockets to an interactive 3D host topology and 2D packet inspector.

## Table of Contents

1. [Features](#features)
2. [Tech Stack & Pinned Versions](#tech-stack--pinned-versions)
3. [Architecture](#architecture)
4. [Project Structure](#project-structure)
5. [Prerequisites](#prerequisites)
6. [Starting the Backend & Frontend (First-Time Setup)](#starting-the-backend--frontend-first-time-setup)
7. [Quick Restart (Subsequent Runs)](#quick-restart-subsequent-runs)
8. [Live Packet Capture Setup](#live-packet-capture-setup)
9. [Verifying the Backend & REST Endpoints](#verifying-the-backend--rest-endpoints)
10. [Environment Variables](#environment-variables)
11. [REST & WebSocket API Summary](#rest--websocket-api-summary)
12. [UI Guide, Filters & Keyboard Shortcuts](#ui-guide-filters--keyboard-shortcuts)
13. [Troubleshooting](#troubleshooting)
14. [Computer Networks Theory Mapping](#computer-networks-theory-mapping)
15. [Security & Ethics Note](#security--ethics-note)

## Features

- **Layer-by-Layer Packet Dissection (L2–L7):** Ethernet / 802.1Q VLAN tags, IPv4 / IPv6 (with extension header walking and fragmentation), ARP, TCP (ports, seq/ack, window, flag chips), UDP, ICMP / ICMPv6, DNS (queries, answers, rcodes), and plain-text HTTP/1.x.
- **Zero-Crash Simulation Fallback:** Automatically detects missing root/Administrator rights or missing Npcap/libpcap drivers and switches seamlessly to **Simulation Mode**—generating realistic Scapy flows (web page loads with DNS + 3-way handshake + HTTP/TLS + FIN teardown, pings, QUIC/NTP/mDNS UDP, IPv6, ARP, and TCP RSTs).
- **Interactive 3D Topology:** Deterministic FNV-1a spherical host placement (inner ring: local LAN/loopback; middle ring: multicast/special; outer ring: external hosts), colour-coded protocol particles moving along quadratic Bézier arcs, and packet-size scaling.
- **2D Telemetry HUD & Packet Inspector:** Live PPS/throughput counters, protocol distribution bars, debounced multi-term filtering, and click-to-inspect L2–L7 breakdown with a 16-byte hex/ASCII payload dump and one-click JSON copy.
- **Bounded Memory & Adaptive Quality:** Fixed GPU pools (`300` particles, `120` arcs), LRU/idle node eviction (max `64` nodes), `200`-row packet table ring buffer, adaptive visual sampling above `300 pps`, and automatic bloom/pixel-ratio downscaling when frame times exceed `24 ms`.
- **Resilient Networking:** Exponential-backoff WebSocket reconnection (`500 ms`–`10 s`, ±20% jitter), heartbeat ping/pong, stale-connection detection, and thread-safe Scapy-to-asyncio bridging via `loop.call_soon_threadsafe`.

## Tech Stack & Pinned Versions

| Layer | Technology | Exact Version |
|---|---|---|
| Backend Web Framework | `fastapi` | `0.115.6` |
| ASGI Server | `uvicorn[standard]` | `0.34.0` |
| WebSockets | `websockets` | `14.1` |
| Packet Dissection / Capture | `scapy` | `2.6.1` |
| Data Validation | `pydantic` | `2.10.4` |
| Frontend 3D Engine | `three` | `0.171.0` |
| Frontend Build Tool | `vite` | `6.0.5` |

No extra third-party libraries, databases, or external CDNs are required.

## Architecture

```text
+-----------------------------------------------------------------------+
|                         Backend (127.0.0.1:8000)                      |
|                                                                       |
|  [CaptureSource: AsyncSniffer] --(call_soon_threadsafe)-->            |
|                                                         |             |
|  [SimulationSource: Scapy flows] --------------------> [TrafficHub]   |
|                                                             |         |
|                                                asyncio.Queue(10000)   |
|                                                             |         |
|  GET /api/health, /api/interfaces, /api/mode    [Broadcaster 100ms]   |
|  POST /api/mode (ModeController + asyncio.Lock) [Stats Loop 1s]       |
+-------------------------------------------------------------|---------+
                                                              |
                                         ws://localhost:8000/ws/traffic
                                                              |
+-------------------------------------------------------------v---------+
|                        Frontend (localhost:5173)                      |
|                                                                       |
|  [TrafficSocket] ---> [State Ring (200) & Spawn Queue (500)]          |
|         |                                  |                          |
|         v                                  v                          |
|  [HUD: Table, Counters,           [Three.js Scene: Nodes (64),        |
|   Filters, Inspector]              Particles (300), Arcs (120)]       |
+-----------------------------------------------------------------------+
```

## Project Structure

```text
network-traffic-analyzer/
├── README.md                          # Project documentation and run guide
├── backend/
│   ├── requirements.txt               # Exact pinned Python dependencies
│   ├── models.py                      # Shared contract constants, env Settings, Pydantic v2 schemas
│   ├── parser.py                      # Pure Scapy-to-JSON L2-L7 dissector (padding trim, never raises)
│   ├── simulator.py                   # Deterministic Scapy flow simulator re-dissected via parser.py
│   ├── capture.py                     # AsyncSniffer wrapper, interface listing, pre-flight, watchdog
│   ├── main.py                        # FastAPI app, TrafficHub, ConnectionManager, ModeController
│   └── verify_backend.py              # Standalone REST and WebSocket verification script
└── frontend/
    ├── index.html                     # Static HUD, scene container, packet table, and inspector markup
    ├── package.json                   # Exact pinned JS dependencies (three 0.171.0, vite 6.0.5)
    ├── vite.config.js                 # Strict dev/preview ports (5173/4173) and ES2020 build target
    └── src/
        ├── main.js                    # Render loop owner, adaptive sampling, keyboard shortcuts, destroy()
        ├── config.js                  # Frontend constants mirroring backend/models.py
        ├── api.js                     # Timeout-guarded REST client (/api/health, /interfaces, /mode)
        ├── socket.js                  # WebSocket client with backoff reconnect and ping/stale timers
        ├── state.js                   # Bounded packet ring (200), spawn queue (500), filter compiler
        ├── scene.js                   # Three.js renderer, OrbitControls, starfield, polar grid, bloom
        ├── nodes.js                   # Deterministic 3D host placement, LRU/idle eviction, label & ring
        ├── particles.js               # Pooled GPU particle system (300) and quadratic Bezier arcs (120)
        ├── picking.js                 # Raycaster click-vs-drag picking and frame-throttled tooltips
        ├── hud.js                     # XSS-safe DOM updates (textContent only) and L2-L7 inspector
        ├── utils.js                   # FNV-1a hash, IP classification, formatters, disposeObject()
        └── styles.css                 # Dark-theme glassmorphic layout and responsive styles
```

## Prerequisites

- **Python** `3.10`, `3.11`, or `3.12`
- **Node.js** `≥ 18` and **npm**
- **Browser:** Current Chrome, Edge, or Firefox with WebGL2 enabled

Verify your versions:

```bash
python --version
node --version
npm --version
```

## Starting the Backend & Frontend (First-Time Setup)

> **Important:** Always start the **backend first** and wait until you see `Application startup complete.` before opening the frontend in your browser. This prevents a brief initial `Backend unreachable` toast.

### Option A — Windows (PowerShell)

**Terminal 1 — Backend (Simulation Mode, no Admin required):**

```powershell
cd network-traffic-analyzer\backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

If PowerShell blocks `Activate.ps1`, run this once in the same window and retry:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

Wait until you see:

```text
INFO ta.main: Mode: simulation (...)
INFO:     Application startup complete.
INFO:     Uvicorn running on http://127.0.0.1:8000 (Press CTRL+C to quit)
```

**Terminal 2 — Frontend (open a new PowerShell window):**

```powershell
cd network-traffic-analyzer\frontend
npm install
npm run dev
```

Open **http://localhost:5173** in your browser.

### Option B — Linux / macOS

**Terminal 1 — Backend (Simulation Mode, no sudo required):**

```bash
cd network-traffic-analyzer/backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

**Terminal 2 — Frontend (open a new terminal):**

```bash
cd network-traffic-analyzer/frontend
npm install
npm run dev
```

Open **http://localhost:5173** in your browser.

## Quick Restart (Subsequent Runs)

Once `.venv` and `node_modules` are already installed, you only need the commands below.

### Windows (PowerShell)

Terminal 1 (Backend):

```powershell
cd network-traffic-analyzer\backend
.\.venv\Scripts\Activate.ps1
python main.py
```

Terminal 2 (Frontend):

```powershell
cd network-traffic-analyzer\frontend
npm run dev
```

*(If your PowerShell prompt already shows `(.venv)` and you are already inside `network-traffic-analyzer\`, just run `cd backend` then `python main.py`.)*

### Linux / macOS

Terminal 1 (Backend):

```bash
cd network-traffic-analyzer/backend
source .venv/bin/activate
python main.py
```

Terminal 2 (Frontend):

```bash
cd network-traffic-analyzer/frontend
npm run dev
```

## Live Packet Capture Setup

By default (`TA_MODE=auto`), the backend checks whether live packet capture is available. If privileges or capture drivers are missing, it logs a warning and starts in **Simulation Mode**.

### Windows

1. Install **Npcap** from https://npcap.com (enable *WinPcap API-compatible Mode* during installation).
2. Open PowerShell **as Administrator**.
3. Navigate to `network-traffic-analyzer\backend`, activate `.venv`, and run `python main.py`.
4. Confirm the log reads `Mode: live on <interface>`.

### Linux

Run the virtual environment's Python interpreter with `sudo` (or grant `CAP_NET_RAW`):

```bash
cd network-traffic-analyzer/backend
sudo ./.venv/bin/python main.py
```

### macOS

Access to `/dev/bpf*` requires root privileges:

```bash
cd network-traffic-analyzer/backend
sudo ./.venv/bin/python main.py
```

## Verifying the Backend & REST Endpoints

With the backend running, open a **third terminal** in `network-traffic-analyzer/backend/` (with `.venv` activated) and run:

```bash
python verify_backend.py
```

It validates `/api/health`, `/api/interfaces`, `/api/mode`, `POST /api/mode` (`simulation` and invalid `422`), WebSocket handshake order (`hello` → `status`), packet schema (all 27 required keys, types, hex/ASCII lengths), `stats` (all 8 protocol keys), and `ping` → `pong`.

Quick manual health check:

**Windows (PowerShell):**

```powershell
curl.exe -s http://127.0.0.1:8000/api/health
```

**Linux / macOS:**

```bash
curl -s http://127.0.0.1:8000/api/health
```

Production frontend build check (should exit `0` with zero errors/warnings):

```bash
cd network-traffic-analyzer/frontend
npm run build
```

## Environment Variables

Set these before running `python main.py` to customize backend behaviour:

| Variable | Default | Description |
|---|---|---|
| `TA_HOST` | `127.0.0.1` | Backend bind address |
| `TA_PORT` | `8000` | Backend listen port |
| `TA_MODE` | `auto` | Initial capture mode: `auto`, `live`, or `simulation` |
| `TA_INTERFACE` | *(unset)* | Preferred interface name for `live`/`auto` |
| `TA_SIM_RATE_PPS` | `20` | Simulator target packets/second (`1`–`5000`) |
| `TA_SIM_SEED` | *(unset)* | Integer RNG seed for deterministic simulation |
| `TA_SIM_BURSTS` | `1` | `1` enables 2 s traffic bursts (10× rate, max 1000 pps); `0` disables |
| `TA_CORS_ORIGINS` | *(unset)* | Comma-separated extra allowed CORS origins |
| `TA_LOG_LEVEL` | `INFO` | Python root log level |

**Example (high-rate burst test):**

Windows (PowerShell):

```powershell
$env:TA_SIM_RATE_PPS="800"; python main.py
```

Linux / macOS:

```bash
TA_SIM_RATE_PPS=800 python main.py
```

**Optional frontend overrides** (create `frontend/.env`):

```env
VITE_REST_URL=http://localhost:8000
VITE_WS_URL=ws://localhost:8000/ws/traffic
```

## REST & WebSocket API Summary

| Kind | Method | Endpoint | Purpose |
|---|---|---|---|
| REST | `GET` | `http://localhost:8000/api/health` | Liveness, uptime, queue depth, and cumulative counters |
| REST | `GET` | `http://localhost:8000/api/interfaces` | Available network interfaces plus `sim0` |
| REST | `GET` | `http://localhost:8000/api/mode` | Current mode, requested mode, active interface, fallback reason |
| REST | `POST` | `http://localhost:8000/api/mode` | Switch mode (`auto` / `live` / `simulation`) and interface |
| WebSocket | — | `ws://localhost:8000/ws/traffic` | Streams `hello` → `status` → `stats` (1 s) & `packet_batch` (100 ms) |

Supported protocol enum (exact order): `["TCP", "UDP", "ICMP", "ICMPv6", "DNS", "HTTP", "ARP", "OTHER"]`.

## UI Guide, Filters & Keyboard Shortcuts

- **3D Controls:** Left-drag to orbit, right-drag to pan, scroll wheel to zoom. Auto-rotate pauses when you drag and resumes after `8 s`.
- **Click-to-Inspect:** Click any moving 3D particle, 3D host sphere, or packet table row to open the right-hand Inspector with Layer 2/3/4/7 details, TCP flag chips, a 16-byte hex/ASCII payload dump, and a **Copy JSON** button.
- **Filter Syntax:** Combine protocol checkboxes with space-separated terms in the filter input (all terms must match):
  - `ip:192.168` — matches source or destination IP
  - `src:192.168.1.5` / `dst:8.8.8.8` — matches specific endpoint
  - `port:53` — matches source or destination port
  - `proto:http` — matches protocol name (case-insensitive)
  - `example.com` — free-text match across IPs, ports, protocol, and info summary
- **Mode Switch:** Select `auto`, `live`, or `simulation` (plus an interface for live mode) and click **Apply**. If live capture is unavailable, the backend falls back to Simulation Mode and displays the reason in a toast.
- **Keyboard Shortcuts:**
  - `Space` — Pause / Resume visuals and table updates (stats continue updating)
  - `R` — Toggle camera auto-rotation
  - `Esc` — Close Inspector and clear selected node (or blur the filter input)

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Backend unreachable` toast on first load | Browser opened before `python main.py` finished starting | Wait for `Application startup complete.` in the backend terminal, then press **F5** to refresh. |
| `Cannot find path ...\backend\backend` | Already inside `network-traffic-analyzer\` when running `cd` | Run `cd backend` (or `cd frontend`) instead of `cd network-traffic-analyzer\backend`. |
| `python -m venv .venv` → Permission denied | `.venv` is already active in that terminal | Skip creating `.venv` and run `pip install -r requirements.txt` and `python main.py` directly. |
| `Address already in use` on port `8000` or `5173` | Another process is holding the port | Windows: `netstat -ano \| findstr ":8000"` then `taskkill /PID <pid> /F`. Linux/macOS: `lsof -i :8000 -i :5173`. |
| CORS error in browser DevTools | Frontend origin not in backend allowlist | Use `http://localhost:5173` (or `4173`), or set `TA_CORS_ORIGINS`. |
| Badge stays on `RECONNECTING (n)` | Backend stopped or unreachable | Confirm `python main.py` is running on `127.0.0.1:8000`. |
| No packets in Live Mode | Inactive/virtual interface selected | Choose your active Wi-Fi/Ethernet adapter in the dropdown and click **Apply**. |
| `Packet capture driver not found` | Npcap (Windows) or `libpcap` (Linux/macOS) missing | Install Npcap from https://npcap.com (or `libpcap`), or stay in Simulation Mode. |
| WebGL unavailable / context lost | Hardware acceleration disabled or GPU driver issue | Enable WebGL2 / hardware acceleration in browser settings and reload. |
| PowerShell `curl` command fails | PowerShell aliases `curl` to `Invoke-WebRequest` | Use `curl.exe` instead of `curl`. |

## Computer Networks Theory Mapping

| Concept | Where It Appears in the Project |
|---|---|
| Layered architecture & encapsulation (OSI / TCP-IP) | Inspector sections: Layer 2 Ethernet → Layer 3 IP/ARP → Layer 4 TCP/UDP/ICMP → Layer 7 DNS/HTTP |
| Ethernet framing, MAC addressing, EtherType | `eth` object (`src_mac`, `dst_mac`, `ethertype`, `ethertype_name`); table `Size (bytes)` = full wire frame length |
| IPv4 vs IPv6 headers, TTL / Hop Limit, fragmentation | `ip` object (`version`, `header_length`, `total_length`, `DF`/`MF` flags, `fragment_offset`, `flow_label`) and `TTL` column |
| ARP address resolution | `ARP` table rows and `arp` object (`who-has` / `is-at`, `hwsrc`, `hwdst`, `psrc`, `pdst`) |
| TCP ports, seq/ack, flags, 3-way handshake & teardown | `tcp` object, coloured flag chips (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`), and simulated handshake/teardown flows |
| UDP connectionless datagrams | `udp` object (`length`, `checksum`) and QUIC/NTP/mDNS flows |
| ICMP / ICMPv6 echo, unreachable, time exceeded | `icmp` object (`type`, `code`, `type_name`, `id`, `seq`) and ping flows |
| DNS resolution | `dns` object (`id`, `is_response`, `qname`, `qtype`, `rcode_name`, `answers`) and `DNS` rows |
| HTTP request / response | `http` object (`kind`, `method`, `path`, `status_code`, `host`) and readable ASCII payload |
| Sockets, well-known ports, client–server roles | `Source IP:Port` / `Destination IP:Port` columns and directional 3D arcs |
| Packet capture, NIC access, privileges, libpcap/Npcap | Live Mode pre-flight checks (`conf.L2listen`) and graceful Simulation Mode fallback |
| Throughput, rate, bandwidth | Top-bar `PPS`, `Throughput` (`bps`), and cumulative protocol counters |

## Security & Ethics Note

Capture packets only on networks you own or have explicit permission to monitor. Captured traffic may contain sensitive data, so do not share or publish it. The backend binds to `127.0.0.1` by default; keep it that way unless you understand the risk of exposing it.
