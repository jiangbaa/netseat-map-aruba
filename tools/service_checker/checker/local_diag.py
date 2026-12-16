"""Local machine network diagnostics & outage root-cause analysis (100% offline/stdlib)."""

from __future__ import annotations

import asyncio
import os
import re
import socket
import struct
import subprocess
import sys
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

from .models import DeviceCheckReport, PingResult
from .probes import probe_ping


@dataclass
class LocalNetworkDiag:
    """Snapshot of the local machine's own LAN/Gateway/DNS health."""

    hostname: str = ""
    platform: str = ""
    local_ips: List[str] = field(default_factory=list)
    default_gateway: Optional[str] = None
    gateway_ping: Optional[PingResult] = None
    dns_servers: List[str] = field(default_factory=list)
    network_state: str = "unknown"  # ok | degraded | offline | unknown
    summary: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if self.gateway_ping is not None:
            d["gateway_ping"] = self.gateway_ping.to_dict()
        return d


def _detect_local_ips() -> List[str]:
    ips: List[str] = []
    # Method 1: UDP route trick (does NOT send any packet, works offline if routing table exists)
    for probe_target in ("10.255.255.255", "192.168.255.255", "172.16.255.255", "8.8.8.8"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((probe_target, 1))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
        except OSError:
            pass
        finally:
            s.close()

    # Method 2: hostname resolution
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except OSError:
        pass

    return ips


def _detect_default_gateway_linux() -> Optional[str]:
    # Pure file read from /proc/net/route — instant & never spawns a process
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            next(f, None)
            for line in f:
                parts = line.strip().split()
                if len(parts) >= 4 and parts[1] == "00000000":
                    flags = int(parts[3], 16)
                    if flags & 0x2:  # RTF_GATEWAY
                        gw_hex = int(parts[2], 16)
                        gw_ip = socket.inet_ntoa(struct.pack("<L", gw_hex))
                        if gw_ip != "0.0.0.0":
                            return gw_ip
    except OSError:
        pass
    return None


def _detect_default_gateway_windows() -> Optional[str]:
    try:
        out = subprocess.check_output(
            ["route", "print", "0.0.0.0"],
            stderr=subprocess.DEVNULL,
            timeout=3,
        ).decode("mbcs", errors="replace")
        # Line format: 0.0.0.0  0.0.0.0  <gateway>  <interface>  <metric>
        m = re.search(r"0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


def _detect_default_gateway_macos() -> Optional[str]:
    try:
        out = subprocess.check_output(
            ["route", "-n", "get", "default"],
            stderr=subprocess.DEVNULL,
            timeout=3,
        ).decode("utf-8", errors="replace")
        m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


def detect_default_gateway() -> Optional[str]:
    if sys.platform.startswith("win"):
        return _detect_default_gateway_windows()
    if sys.platform == "darwin":
        return _detect_default_gateway_macos()
    return _detect_default_gateway_linux()


def detect_system_dns() -> List[str]:
    servers: List[str] = []
    if sys.platform.startswith("win"):
        try:
            out = subprocess.check_output(
                ["ipconfig", "/all"],
                stderr=subprocess.DEVNULL,
                timeout=3,
            ).decode("mbcs", errors="replace")
            # Match English "DNS Servers" or Traditional/Simplified Chinese "DNS 伺服器 / DNS 服务器"
            capture = False
            for line in out.splitlines():
                if re.search(r"DNS\s*(?:Servers|伺服器|服务器)", line, re.IGNORECASE):
                    capture = True
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m and m.group(1) not in servers:
                        servers.append(m.group(1))
                elif capture:
                    if ":" in line:
                        capture = False
                    else:
                        m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                        if m and m.group(1) not in servers:
                            servers.append(m.group(1))
        except Exception:
            pass
    else:
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2 and parts[1] not in servers:
                            servers.append(parts[1])
        except OSError:
            pass
    return servers[:4]


async def run_local_network_diag(timeout: float = 1.5, demo: bool = False) -> LocalNetworkDiag:
    """Inspect local PC's IP, Default Gateway reachability, and DNS config."""
    hostname = socket.gethostname()
    plat = f"{sys.platform} ({os.name})"

    if demo:
        gw_ping = PingResult(
            enabled=True,
            status="ok",
            sent=2,
            received=2,
            packet_loss_pct=0.0,
            min_ms=0.6,
            avg_ms=0.8,
            max_ms=1.0,
            jitter_ms=0.4,
            rtts_ms=[0.6, 1.0],
            message="正常 (avg 0.8ms, jitter 0.4ms, loss 0.0%)",
        )
        return LocalNetworkDiag(
            hostname=hostname,
            platform=plat,
            local_ips=["10.10.1.105"],
            default_gateway="10.10.1.254",
            gateway_ping=gw_ping,
            dns_servers=["10.10.1.10", "10.10.1.11"],
            network_state="ok",
            summary="本機網路正常（閘道 10.10.1.254 可達，延遲 0.8ms）",
        )

    local_ips = await asyncio.to_thread(_detect_local_ips)
    gateway = await asyncio.to_thread(detect_default_gateway)
    dns_servers = await asyncio.to_thread(detect_system_dns)

    if not local_ips and not gateway:
        return LocalNetworkDiag(
            hostname=hostname,
            platform=plat,
            local_ips=[],
            default_gateway=None,
            gateway_ping=None,
            dns_servers=dns_servers,
            network_state="offline",
            summary="本機未偵測到有效區域網路 IP 與預設閘道（可能網路線未接、Wi-Fi 中斷或網卡停用）",
        )

    gw_ping: Optional[PingResult] = None
    if gateway:
        gw_ping = await probe_ping(gateway, count=2, timeout=timeout, warn_ms=50.0, loss_warn_pct=1.0)
        if gw_ping.status == "ok":
            state = "ok"
            summary = f"本機與預設閘道 ({gateway}) 連線正常（avg {gw_ping.avg_ms}ms）"
        elif gw_ping.status == "warn":
            state = "degraded"
            summary = f"本機預設閘道 ({gateway}) 連線不穩：{gw_ping.message}"
        else:
            state = "offline"
            summary = f"本機無法連通預設閘道 ({gateway})，請優先檢查本機網卡、網路線或存取層交換器！"
    else:
        state = "degraded"
        summary = f"本機已取得 IP ({', '.join(local_ips)})，但未偵測到預設閘道（可能僅限同網段連線）"

    return LocalNetworkDiag(
        hostname=hostname,
        platform=plat,
        local_ips=local_ips,
        default_gateway=gateway,
        gateway_ping=gw_ping,
        dns_servers=dns_servers,
        network_state=state,
        summary=summary,
    )


def analyze_outage_root_cause(
    local_diag: Optional[LocalNetworkDiag],
    reports: List[DeviceCheckReport],
) -> List[str]:
    """Produce actionable outage root-cause hints based on local gateway + target scan results."""
    hints: List[str] = []
    total = len(reports)
    down_devs = [r for r in reports if r.status == "down"]
    warn_devs = [r for r in reports if r.status == "warn"]

    if local_diag and local_diag.network_state == "offline":
        hints.append(
            f"【疑似本機網路中斷】{local_diag.summary} — 在本機連線恢復前，以下多數設備異常可能皆為本機端斷線所致。"
        )
        return hints

    if local_diag and local_diag.network_state == "degraded":
        hints.append(f"【本機連線警示】{local_diag.summary}")

    if not down_devs and not warn_devs:
        hints.append("所有受測設備與服務目前皆正常運作，無異常告警。")
        return hints

    # Check if ALL targets failed Ping (possible upstream/core switch or routing outage)
    ping_enabled_devs = [r for r in reports if r.ping.enabled]
    ping_down_devs = [r for r in ping_enabled_devs if r.ping.status in ("down", "error")]
    if len(ping_enabled_devs) >= 3 and len(ping_down_devs) == len(ping_enabled_devs):
        hints.append(
            f"【疑似核心網路/路由中斷】本機閘道正常，但全部 {len(ping_down_devs)} 台目標設備皆 Ping 逾時，請檢查核心交換器、跨網段路由或防火牆策略。"
        )
    else:
        # Categorize ping-ok-but-service-down vs host-down
        svc_only_down = [r for r in down_devs if r.ping.enabled and r.ping.status in ("ok", "warn")]
        host_down = [r for r in down_devs if not (r.ping.enabled and r.ping.status in ("ok", "warn"))]

        if host_down:
            names = "、".join(f"{r.name} ({r.host})" for r in host_down[:5])
            more = f" 等共 {len(host_down)} 台" if len(host_down) > 5 else ""
            hints.append(f"【主機離線/無回應】{names}{more} Ping 與服務皆無法連線，請確認設備電源、網卡或上聯埠狀態。")

        if svc_only_down:
            items = []
            for r in svc_only_down[:5]:
                failed_svcs = [s.name for s in r.services if s.status in ("down", "error")]
                items.append(f"{r.name}: {', '.join(failed_svcs)}")
            hints.append(
                f"【服務層異常（主機 Ping 正常）】{'；'.join(items)} — 主機本身在線，請優先檢查對應服務程序、連接埠監聽或本機防火牆。"
            )

    # Check DNS/AD/SSL specific warnings
    dns_fails = [
        r.name for r in reports for s in r.services if s.type == "dns" and s.status in ("down", "error")
    ]
    if dns_fails:
        hints.append(f"【DNS 異常影響】{', '.join(set(dns_fails))} DNS 解析失敗，可能導致網域內其他服務無法透過主機名稱連線。")

    ssl_warns = [
        f"{r.name} ({s.name})"
        for r in reports
        for s in r.services
        if "憑證" in s.message and s.status in ("warn", "down")
    ]
    if ssl_warns:
        hints.append(f"【SSL 憑證提醒】{', '.join(ssl_warns)} 憑證即將到期或已過期，請安排更新。")

    if warn_devs and not down_devs and len(hints) == 0:
        hints.append(f"【預警狀態】共 {len(warn_devs)} 台設備處於預警（高延遲、部分封包遺失或憑證即將到期），請檢視下方明細。")

    return hints
