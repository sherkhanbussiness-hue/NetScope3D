from __future__ import annotations

import asyncio
import heapq
import itertools
import logging
import random
import time
from typing import Callable

from scapy.config import conf
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoReply, ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw

from parser import ParseResult, parse_packet

conf.verb = 0
logger = logging.getLogger("ta.sim")

_GATEWAY_IP = "192.168.1.1"
_GATEWAY_MAC = "aa:bb:cc:00:00:01"

_LOCAL_HOSTS: tuple[tuple[str, str, int], ...] = (
    ("192.168.1.2", "aa:bb:cc:00:00:02", 128),
    ("192.168.1.3", "aa:bb:cc:00:00:03", 128),
    ("192.168.1.4", "aa:bb:cc:00:00:04", 128),
    ("192.168.1.5", "aa:bb:cc:00:00:05", 64),
    ("192.168.1.6", "aa:bb:cc:00:00:06", 64),
    ("192.168.1.7", "aa:bb:cc:00:00:07", 64),
    ("192.168.1.8", "aa:bb:cc:00:00:08", 64),
    ("192.168.1.9", "aa:bb:cc:00:00:09", 64),
)

_EXTERNAL_HOSTS: tuple[tuple[str, str], ...] = (
    ("8.8.8.8", "dns.google"),
    ("1.1.1.1", "one.one.one.one"),
    ("93.184.216.34", "example.com"),
    ("142.250.185.78", "www.google.com"),
    ("151.101.1.69", "www.reddit.com"),
    ("104.16.132.229", "www.cloudflare.com"),
    ("13.107.42.14", "www.microsoft.com"),
    ("140.82.112.3", "github.com"),
    ("31.13.71.36", "www.facebook.com"),
    ("52.84.150.39", "www.amazon.com"),
    ("185.199.108.153", "pages.github.io"),
    ("199.232.69.194", "pypi.org"),
    ("151.101.193.140", "stackoverflow.com"),
    ("172.217.14.206", "youtube.com"),
    ("104.244.42.1", "x.com"),
    ("23.215.0.138", "www.akamai.com"),
    ("192.0.78.24", "wordpress.com"),
    ("157.240.22.35", "instagram.com"),
    ("34.117.59.81", "httpbin.org"),
    ("54.239.28.85", "aws.amazon.com"),
)

_LOCAL_V6_HOSTS: tuple[tuple[str, str], ...] = (
    ("2001:db8:1::2", "aa:bb:cc:00:00:02"),
    ("2001:db8:1::5", "aa:bb:cc:00:00:05"),
    ("2001:db8:1::6", "aa:bb:cc:00:00:06"),
)

_EXTERNAL_V6_HOSTS: tuple[str, ...] = (
    "2606:4700:4700::1111",
    "2a00:1450:4001:81b::200e",
    "2001:4860:4860::8888",
    "2620:fe::fe",
)


class SimulationSource:
    mode: str = "simulation"
    iface: str = "sim0"

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        hub_ingest: Callable[[ParseResult], None],
        rate_pps: int,
        seed: int | None,
        bursts: bool,
    ) -> None:
        self._loop = loop
        self._hub_ingest = hub_ingest
        self._rate_pps = max(1, min(5000, rate_pps))
        self._rng = random.Random(seed)
        self._bursts = bursts
        self._task: asyncio.Task[None] | None = None
        self._seq_counter = itertools.count(1)
        self._ip_id = self._rng.randint(1000, 50000)
        self._ping_seq = 1

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def start(self) -> None:
        if self.running:
            return
        self._task = asyncio.create_task(self._run(), name="simulation-source")

    async def stop(self) -> None:
        task = self._task
        self._task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    def _next_ip_id(self) -> int:
        self._ip_id = (self._ip_id + 1) & 0xFFFF
        return self._ip_id

    def _inbound_ttl(self) -> int:
        base = 64 if self._rng.random() < 0.7 else 128
        return base - self._rng.randint(8, 20)

    def _rand_bytes(self, length: int) -> bytes:
        return self._rng.randbytes(length)

    def _redissect(self, built: Packet, ts: float) -> Packet:
        p = Ether(bytes(built))
        p.time = ts
        return p

    def _flow_web(self) -> list[tuple[float, Packet]]:
        client_ip, client_mac, client_ttl = self._rng.choice(_LOCAL_HOSTS)
        server_ip, domain = self._rng.choice(_EXTERNAL_HOSTS)
        use_http = self._rng.random() < 0.45
        server_port = 80 if use_http else 443
        client_port = self._rng.randint(49152, 65000)
        dns_sport = self._rng.randint(49152, 65000)
        dns_id = self._rng.randint(1, 65535)

        events: list[tuple[float, Packet]] = []
        t = 0.0

        q_pkt = (
            Ether(src=client_mac, dst=_GATEWAY_MAC)
            / IP(src=client_ip, dst=_GATEWAY_IP, ttl=client_ttl, id=self._next_ip_id())
            / UDP(sport=dns_sport, dport=53)
            / DNS(id=dns_id, rd=1, qd=DNSQR(qname=domain, qtype="A"))
        )
        events.append((t, q_pkt))
        t += self._rng.uniform(0.015, 0.045)

        r_pkt = (
            Ether(src=_GATEWAY_MAC, dst=client_mac)
            / IP(src=_GATEWAY_IP, dst=client_ip, ttl=64, id=self._next_ip_id())
            / UDP(sport=53, dport=dns_sport)
            / DNS(
                id=dns_id,
                qr=1,
                aa=0,
                rd=1,
                ra=1,
                qd=DNSQR(qname=domain, qtype="A"),
                an=DNSRR(rrname=domain, type="A", ttl=300, rdata=server_ip),
            )
        )
        events.append((t, r_pkt))
        t += self._rng.uniform(0.01, 0.03)

        c_seq = self._rng.randint(100000, 3000000000)
        s_seq = self._rng.randint(100000, 3000000000)
        in_ttl = self._inbound_ttl()

        syn = (
            Ether(src=client_mac, dst=_GATEWAY_MAC)
            / IP(src=client_ip, dst=server_ip, ttl=client_ttl, flags="DF", id=self._next_ip_id())
            / TCP(sport=client_port, dport=server_port, flags="S", seq=c_seq, ack=0, window=64240)
        )
        events.append((t, syn))
        t += self._rng.uniform(0.015, 0.05)

        syn_ack = (
            Ether(src=_GATEWAY_MAC, dst=client_mac)
            / IP(src=server_ip, dst=client_ip, ttl=in_ttl, flags="DF", id=self._next_ip_id())
            / TCP(sport=server_port, dport=client_port, flags="SA", seq=s_seq, ack=c_seq + 1, window=65535)
        )
        events.append((t, syn_ack))
        c_seq += 1
        s_seq += 1
        t += self._rng.uniform(0.005, 0.02)

        ack = (
            Ether(src=client_mac, dst=_GATEWAY_MAC)
            / IP(src=client_ip, dst=server_ip, ttl=client_ttl, flags="DF", id=self._next_ip_id())
            / TCP(sport=client_port, dport=server_port, flags="A", seq=c_seq, ack=s_seq, window=64240)
        )
        events.append((t, ack))
        t += self._rng.uniform(0.005, 0.02)

        if use_http:
            path = self._rng.choice(["/", "/index.html", "/api/status", "/docs", "/assets/app.js"])
            req_bytes = f"GET {path} HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: NetAnalyzer/1.0\r\n\r\n".encode("ascii")
        else:
            req_bytes = b"\x16\x03\x01" + self._rand_bytes(self._rng.randint(90, 220))

        req_pkt = (
            Ether(src=client_mac, dst=_GATEWAY_MAC)
            / IP(src=client_ip, dst=server_ip, ttl=client_ttl, flags="DF", id=self._next_ip_id())
            / TCP(sport=client_port, dport=server_port, flags="PA", seq=c_seq, ack=s_seq, window=64240)
            / Raw(load=req_bytes)
        )
        events.append((t, req_pkt))
        c_seq += len(req_bytes)
        t += self._rng.uniform(0.02, 0.06)

        seg_count = self._rng.randint(3, 8)
        for idx in range(seg_count):
            if use_http and idx == 0:
                seg_bytes = (
                    f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: {domain}\r\n\r\n"
                    f"<html><body><h1>{domain}</h1></body></html>"
                ).encode("ascii")
            else:
                seg_bytes = self._rand_bytes(self._rng.randint(64, 1380))
            seg_pkt = (
                Ether(src=_GATEWAY_MAC, dst=client_mac)
                / IP(src=server_ip, dst=client_ip, ttl=in_ttl, flags="DF", id=self._next_ip_id())
                / TCP(sport=server_port, dport=client_port, flags="PA", seq=s_seq, ack=c_seq, window=65535)
                / Raw(load=seg_bytes)
            )
            events.append((t, seg_pkt))
            s_seq += len(seg_bytes)
            t += self._rng.uniform(0.005, 0.025)

        c_ack = (
            Ether(src=client_mac, dst=_GATEWAY_MAC)
            / IP(src=client_ip, dst=server_ip, ttl=client_ttl, flags="DF", id=self._next_ip_id())
            / TCP(sport=client_port, dport=server_port, flags="A", seq=c_seq, ack=s_seq, window=64240)
        )
        events.append((t, c_ack))
        t += self._rng.uniform(0.01, 0.03)

        fin_c = (
            Ether(src=client_mac, dst=_GATEWAY_MAC)
            / IP(src=client_ip, dst=server_ip, ttl=client_ttl, flags="DF", id=self._next_ip_id())
            / TCP(sport=client_port, dport=server_port, flags="FA", seq=c_seq, ack=s_seq, window=64240)
        )
        events.append((t, fin_c))
        c_seq += 1
        t += self._rng.uniform(0.015, 0.04)

        fin_s = (
            Ether(src=_GATEWAY_MAC, dst=client_mac)
            / IP(src=server_ip, dst=client_ip, ttl=in_ttl, flags="DF", id=self._next_ip_id())
            / TCP(sport=server_port, dport=client_port, flags="FA", seq=s_seq, ack=c_seq, window=65535)
        )
        events.append((t, fin_s))
        s_seq += 1
        t += self._rng.uniform(0.005, 0.02)

        final_ack = (
            Ether(src=client_mac, dst=_GATEWAY_MAC)
            / IP(src=client_ip, dst=server_ip, ttl=client_ttl, flags="DF", id=self._next_ip_id())
            / TCP(sport=client_port, dport=server_port, flags="A", seq=c_seq, ack=s_seq, window=64240)
        )
        events.append((t, final_ack))
        return events

    def _flow_ping(self) -> list[tuple[float, Packet]]:
        client_ip, client_mac, client_ttl = self._rng.choice(_LOCAL_HOSTS)
        target_ip, _ = self._rng.choice(_EXTERNAL_HOSTS[:6])
        icmp_id = self._rng.randint(1000, 9999)
        payload = b"abcdefghijklmnopqrstuvwabcdefghi"
        events: list[tuple[float, Packet]] = []
        t = 0.0
        for _ in range(self._rng.randint(2, 4)):
            seq = self._ping_seq
            self._ping_seq = (self._ping_seq % 65535) + 1
            req = (
                Ether(src=client_mac, dst=_GATEWAY_MAC)
                / IP(src=client_ip, dst=target_ip, ttl=client_ttl, id=self._next_ip_id())
                / ICMP(type=8, code=0, id=icmp_id, seq=seq)
                / Raw(load=payload)
            )
            events.append((t, req))
            t += self._rng.uniform(0.015, 0.045)
            rep = (
                Ether(src=_GATEWAY_MAC, dst=client_mac)
                / IP(src=target_ip, dst=client_ip, ttl=self._rng.randint(52, 64), id=self._next_ip_id())
                / ICMP(type=0, code=0, id=icmp_id, seq=seq)
                / Raw(load=payload)
            )
            events.append((t, rep))
            t += self._rng.uniform(0.15, 0.35)
        return events

    def _flow_udp(self) -> list[tuple[float, Packet]]:
        client_ip, client_mac, client_ttl = self._rng.choice(_LOCAL_HOSTS)
        kind = self._rng.choice(["quic", "ntp", "mdns"])
        events: list[tuple[float, Packet]] = []
        t = 0.0

        if kind == "quic":
            server_ip, _ = self._rng.choice(_EXTERNAL_HOSTS)
            sport = self._rng.randint(49152, 65000)
            in_ttl = self._inbound_ttl()
            for i in range(self._rng.randint(4, 8)):
                outbound = i % 2 == 0
                if outbound:
                    pkt = (
                        Ether(src=client_mac, dst=_GATEWAY_MAC)
                        / IP(src=client_ip, dst=server_ip, ttl=client_ttl, id=self._next_ip_id())
                        / UDP(sport=sport, dport=443)
                        / Raw(load=self._rand_bytes(self._rng.randint(100, 1200)))
                    )
                else:
                    pkt = (
                        Ether(src=_GATEWAY_MAC, dst=client_mac)
                        / IP(src=server_ip, dst=client_ip, ttl=in_ttl, id=self._next_ip_id())
                        / UDP(sport=443, dport=sport)
                        / Raw(load=self._rand_bytes(self._rng.randint(200, 1200)))
                    )
                events.append((t, pkt))
                t += self._rng.uniform(0.01, 0.04)
        elif kind == "ntp":
            server_ip = "216.239.35.0"
            sport = self._rng.randint(49152, 65000)
            req = (
                Ether(src=client_mac, dst=_GATEWAY_MAC)
                / IP(src=client_ip, dst=server_ip, ttl=client_ttl, id=self._next_ip_id())
                / UDP(sport=sport, dport=123)
                / Raw(load=b"\x23" + b"\x00" * 47)
            )
            rep = (
                Ether(src=_GATEWAY_MAC, dst=client_mac)
                / IP(src=server_ip, dst=client_ip, ttl=self._inbound_ttl(), id=self._next_ip_id())
                / UDP(sport=123, dport=sport)
                / Raw(load=b"\x24" + self._rand_bytes(47))
            )
            events.append((0.0, req))
            events.append((0.03, rep))
        else:
            mdns_q = (
                Ether(src=client_mac, dst="01:00:5e:00:00:fb")
                / IP(src=client_ip, dst="224.0.0.251", ttl=255, id=self._next_ip_id())
                / UDP(sport=5353, dport=5353)
                / DNS(id=0, rd=0, qd=DNSQR(qname="_http._tcp.local", qtype="PTR"))
            )
            events.append((0.0, mdns_q))
        return events

    def _flow_ipv6(self) -> list[tuple[float, Packet]]:
        client_ip, client_mac = self._rng.choice(_LOCAL_V6_HOSTS)
        server_ip = self._rng.choice(_EXTERNAL_V6_HOSTS)
        events: list[tuple[float, Packet]] = []
        choice = self._rng.random()

        if choice < 0.4:
            icmp_id = self._rng.randint(100, 9999)
            seq = self._ping_seq
            self._ping_seq = (self._ping_seq % 65535) + 1
            req = (
                Ether(src=client_mac, dst=_GATEWAY_MAC)
                / IPv6(src=client_ip, dst=server_ip, hlim=64)
                / ICMPv6EchoRequest(id=icmp_id, seq=seq, data=b"ipv6-echo-payload-data")
            )
            rep = (
                Ether(src=_GATEWAY_MAC, dst=client_mac)
                / IPv6(src=server_ip, dst=client_ip, hlim=57)
                / ICMPv6EchoReply(id=icmp_id, seq=seq, data=b"ipv6-echo-payload-data")
            )
            events.append((0.0, req))
            events.append((0.03, rep))
        elif choice < 0.75:
            sport = self._rng.randint(50000, 65000)
            c_seq = self._rng.randint(100000, 2000000000)
            s_seq = self._rng.randint(100000, 2000000000)
            syn = (
                Ether(src=client_mac, dst=_GATEWAY_MAC)
                / IPv6(src=client_ip, dst=server_ip, hlim=64)
                / TCP(sport=sport, dport=443, flags="S", seq=c_seq, ack=0, window=64240)
            )
            syn_ack = (
                Ether(src=_GATEWAY_MAC, dst=client_mac)
                / IPv6(src=server_ip, dst=client_ip, hlim=57)
                / TCP(sport=443, dport=sport, flags="SA", seq=s_seq, ack=c_seq + 1, window=65535)
            )
            ack = (
                Ether(src=client_mac, dst=_GATEWAY_MAC)
                / IPv6(src=client_ip, dst=server_ip, hlim=64)
                / TCP(sport=sport, dport=443, flags="A", seq=c_seq + 1, ack=s_seq + 1, window=64240)
            )
            events.extend([(0.0, syn), (0.025, syn_ack), (0.04, ack)])
        else:
            sport = self._rng.randint(50000, 65000)
            u_pkt = (
                Ether(src=client_mac, dst=_GATEWAY_MAC)
                / IPv6(src=client_ip, dst=server_ip, hlim=64)
                / UDP(sport=sport, dport=443)
                / Raw(load=self._rand_bytes(256))
            )
            events.append((0.0, u_pkt))
        return events

    def _flow_arp(self) -> list[tuple[float, Packet]]:
        src_ip, src_mac, _ = self._rng.choice(_LOCAL_HOSTS)
        if self._rng.random() < 0.5:
            dst_ip, dst_mac = _GATEWAY_IP, _GATEWAY_MAC
        else:
            dst_ip, dst_mac, _ = self._rng.choice(_LOCAL_HOSTS)
            if dst_ip == src_ip:
                dst_ip, dst_mac = _GATEWAY_IP, _GATEWAY_MAC

        who_has = (
            Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=1, hwsrc=src_mac, hwdst="00:00:00:00:00:00", psrc=src_ip, pdst=dst_ip)
        )
        is_at = (
            Ether(src=dst_mac, dst=src_mac)
            / ARP(op=2, hwsrc=dst_mac, hwdst=src_mac, psrc=dst_ip, pdst=src_ip)
        )
        return [(0.0, who_has), (0.02, is_at)]

    def _flow_rst(self) -> list[tuple[float, Packet]]:
        client_ip, client_mac, client_ttl = self._rng.choice(_LOCAL_HOSTS)
        server_ip, _ = self._rng.choice(_EXTERNAL_HOSTS)
        sport = self._rng.randint(49152, 65000)
        dport = self._rng.choice([22, 23, 3389, 8080, 8443])
        c_seq = self._rng.randint(100000, 3000000000)
        syn = (
            Ether(src=client_mac, dst=_GATEWAY_MAC)
            / IP(src=client_ip, dst=server_ip, ttl=client_ttl, flags="DF", id=self._next_ip_id())
            / TCP(sport=sport, dport=dport, flags="S", seq=c_seq, ack=0, window=64240)
        )
        rst = (
            Ether(src=_GATEWAY_MAC, dst=client_mac)
            / IP(src=server_ip, dst=client_ip, ttl=self._inbound_ttl(), flags="DF", id=self._next_ip_id())
            / TCP(sport=dport, dport=sport, flags="RA", seq=0, ack=c_seq + 1, window=0)
        )
        return [(0.0, syn), (0.025, rst)]

    def _generate_flow(self) -> list[tuple[float, Packet]]:
        r = self._rng.random()
        if r < 0.50:
            return self._flow_web()
        if r < 0.68:
            return self._flow_udp()
        if r < 0.80:
            return self._flow_ping()
        if r < 0.90:
            return self._flow_ipv6()
        if r < 0.96:
            return self._flow_arp()
        return self._flow_rst()

    async def _run(self) -> None:
        heap: list[tuple[float, int, Packet]] = []
        now = time.monotonic()
        next_burst_at = now + self._rng.uniform(25.0, 40.0)
        burst_until = 0.0
        flow_credit = 0.0
        last_tick = now

        try:
            while True:
                now = time.monotonic()
                dt = min(0.1, max(0.0, now - last_tick))
                last_tick = now

                if self._bursts and now >= next_burst_at:
                    burst_until = now + 2.0
                    next_burst_at = now + self._rng.uniform(25.0, 40.0)

                effective_pps = float(self._rate_pps)
                if now < burst_until:
                    effective_pps = min(1000.0, effective_pps * 10.0)

                flow_credit += (effective_pps / 8.0) * dt
                while flow_credit >= 1.0 and len(heap) < 4000:
                    flow_credit -= 1.0
                    for rel_delay, raw_pkt in self._generate_flow():
                        due = now + rel_delay
                        heapq.heappush(heap, (due, next(self._seq_counter), raw_pkt))

                emitted = 0
                wall_now = time.time()
                while heap and heap[0][0] <= now and emitted < 400:
                    _, _, built = heapq.heappop(heap)
                    pkt = self._redissect(built, wall_now)
                    result = parse_packet(pkt, interface=self.iface, is_simulated=True)
                    self._hub_ingest(result)
                    emitted += 1

                await asyncio.sleep(0.02)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Unexpected error in simulation loop; continuing")
