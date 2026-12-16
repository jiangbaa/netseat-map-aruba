"""Concurrent multi-device scan engine and built-in enterprise demo simulator."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import random
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from .local_diag import LocalNetworkDiag, analyze_outage_root_cause, run_local_network_diag
from .models import (
    DeviceCheckReport,
    DeviceTarget,
    PingResult,
    ScanSummary,
    ServiceCheckConfig,
    ServiceCheckResult,
)
from .probes import compute_jitter, probe_ping, run_service_probe


def _iso_now() -> str:
    return dt.datetime.now().astimezone().isoformat(timespec="seconds")


def compute_device_status(ping: PingResult, services: List[ServiceCheckResult]) -> str:
    """Aggregate Ping + service check statuses into overall device health (ok | warn | down)."""
    active_services = [s for s in services if s.status != "skipped"]
    any_svc_down = any(s.status in ("down", "error") for s in active_services)
    any_svc_warn = any(s.status == "warn" for s in active_services)
    any_svc_ok = any(s.status == "ok" for s in active_services)

    if any_svc_down:
        return "down"
    if ping.enabled and ping.status in ("down", "error"):
        # If ICMP is blocked by firewall yet application services respond, treat as warn rather than total outage
        return "warn" if any_svc_ok else "down"
    if (ping.enabled and ping.status == "warn") or any_svc_warn:
        return "warn"
    return "ok"


async def scan_device(
    target: DeviceTarget,
    timeout: float = 3.0,
    ping_count_override: Optional[int] = None,
) -> DeviceCheckReport:
    """Concurrently execute Ping and all enabled service probes for one device."""
    t0 = time.perf_counter()

    ping_task = (
        probe_ping(
            host=target.host,
            count=ping_count_override if ping_count_override is not None else target.ping_count,
            timeout=timeout,
            warn_ms=target.ping_warn_ms,
            loss_warn_pct=target.loss_warn_pct,
        )
        if target.ping_enabled
        else asyncio.sleep(0, result=PingResult(enabled=False, status="skipped", message="未啟用 Ping"))
    )

    svc_tasks = [run_service_probe(target.host, svc, default_timeout=timeout) for svc in target.services]

    gathered = await asyncio.gather(ping_task, *svc_tasks)
    ping_res: PingResult = gathered[0]
    svc_results: List[ServiceCheckResult] = list(gathered[1:])

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    overall = compute_device_status(ping_res, svc_results)

    return DeviceCheckReport(
        id=target.id,
        name=target.name,
        host=target.host,
        group=target.group,
        role=target.role,
        status=overall,
        ping=ping_res,
        services=svc_results,
        checked_at=_iso_now(),
        duration_ms=duration_ms,
        tags=list(target.tags),
        notes=target.notes,
    )


def summarize_scan(
    reports: List[DeviceCheckReport],
    started_at: str,
    duration_ms: float,
    mode: str = "live",
    local_diag: Optional[LocalNetworkDiag] = None,
) -> ScanSummary:
    devices_ok = sum(1 for r in reports if r.status == "ok")
    devices_warn = sum(1 for r in reports if r.status == "warn")
    devices_down = sum(1 for r in reports if r.status == "down")

    all_svcs = [s for r in reports for s in r.services if s.status != "skipped"]
    services_ok = sum(1 for s in all_svcs if s.status == "ok")
    services_warn = sum(1 for s in all_svcs if s.status == "warn")
    services_down = sum(1 for s in all_svcs if s.status in ("down", "error"))

    ping_avgs = [r.ping.avg_ms for r in reports if r.ping.enabled and r.ping.avg_ms is not None]
    avg_ping_ms = round(sum(ping_avgs) / len(ping_avgs), 2) if ping_avgs else None
    diagnosis = analyze_outage_root_cause(local_diag, reports)

    return ScanSummary(
        scan_id=uuid.uuid4().hex[:10],
        started_at=started_at,
        finished_at=_iso_now(),
        duration_ms=round(duration_ms, 2),
        mode=mode,
        total_devices=len(reports),
        devices_ok=devices_ok,
        devices_warn=devices_warn,
        devices_down=devices_down,
        total_services=len(all_svcs),
        services_ok=services_ok,
        services_warn=services_warn,
        services_down=services_down,
        avg_ping_ms=avg_ping_ms,
        results=reports,
        local_network=local_diag.to_dict() if local_diag is not None else None,
        diagnosis=diagnosis,
    )


def append_scan_history(history_file: Path, summary: ScanSummary) -> Dict[str, Any]:
    """Append compact scan record to local JSONL file so outage history persists across restarts."""
    entry: Dict[str, Any] = {
        "scan_id": summary.scan_id,
        "finished_at": summary.finished_at,
        "duration_ms": summary.duration_ms,
        "mode": summary.mode,
        "devices_ok": summary.devices_ok,
        "devices_warn": summary.devices_warn,
        "devices_down": summary.devices_down,
        "avg_ping_ms": summary.avg_ping_ms,
        "network_state": (summary.local_network or {}).get("network_state", "unknown"),
        "down_hosts": [r.host for r in summary.results if r.status == "down"],
    }
    try:
        history_file.parent.mkdir(parents=True, exist_ok=True)
        with history_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        pass
    return entry


def load_scan_history(history_file: Path, limit: int = 30) -> List[Dict[str, Any]]:
    """Load recent local scan history entries from JSONL file."""
    if not history_file.exists():
        return []
    items: List[Dict[str, Any]] = []
    try:
        with history_file.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except OSError:
        return []
    return items[-limit:]


async def scan_all_devices(
    targets: List[DeviceTarget],
    concurrency: int = 32,
    timeout: float = 3.0,
    ping_count: Optional[int] = None,
    demo: bool = False,
    check_local_network: bool = True,
) -> ScanSummary:
    """Concurrently scan local gateway + all devices with bounded concurrency."""
    started_at = _iso_now()
    t0 = time.perf_counter()

    local_task = (
        run_local_network_diag(timeout=min(timeout, 2.0), demo=demo)
        if check_local_network
        else asyncio.sleep(0, result=None)
    )

    if demo:
        local_diag, reports = await asyncio.gather(local_task, _run_demo_scan(targets))
        return summarize_scan(
            reports,
            started_at,
            (time.perf_counter() - t0) * 1000.0,
            mode="demo",
            local_diag=local_diag,
        )

    sem = asyncio.Semaphore(max(1, concurrency))

    async def _bounded(target: DeviceTarget) -> DeviceCheckReport:
        async with sem:
            return await scan_device(target, timeout=timeout, ping_count_override=ping_count)

    results_all = await asyncio.gather(local_task, *[_bounded(t) for t in targets])
    local_diag = results_all[0]
    reports = list(results_all[1:])
    return summarize_scan(
        reports,
        started_at,
        (time.perf_counter() - t0) * 1000.0,
        mode="live",
        local_diag=local_diag,
    )


# ============================================================================
# Demo Targets & Realistic Simulator (--demo mode)
# ============================================================================

def build_demo_targets() -> List[DeviceTarget]:
    """Return a realistic enterprise target set covering AD, DHCP, DNS, Web, DB, and Network."""
    return [
        DeviceTarget(
            id="dc-01",
            name="AD-DC01 (主網域控制站)",
            host="10.10.1.10",
            group="核心基礎服務",
            role="ad_dc",
            ping_count=4,
            tags=["AD", "DNS", "Critical"],
            notes="Primary Domain Controller & Internal DNS",
            services=[
                ServiceCheckConfig(type="ad", name="Active Directory", params={"ports": [389, 636, 88, 445]}),
                ServiceCheckConfig(type="dns", name="內部 DNS (corp.local)", port=53, params={"query": "corp.local", "record_type": "A"}),
            ],
        ),
        DeviceTarget(
            id="dc-02",
            name="AD-DC02 (備援網域控制站)",
            host="10.10.1.11",
            group="核心基礎服務",
            role="ad_dc",
            ping_count=4,
            tags=["AD", "DNS"],
            notes="Secondary Domain Controller",
            services=[
                ServiceCheckConfig(type="ad", name="Active Directory", params={"ports": [389, 636, 88, 445], "ssl_warn_days": 30}),
                ServiceCheckConfig(type="dns", name="內部 DNS (_ldap SRV)", port=53, params={"query": "_ldap._tcp.corp.local", "record_type": "SRV"}),
            ],
        ),
        DeviceTarget(
            id="dhcp-01",
            name="DHCP-SRV01 (企業配發主機)",
            host="10.10.1.20",
            group="核心基礎服務",
            role="dhcp",
            ping_count=4,
            tags=["DHCP", "Network"],
            notes="Windows DHCP Failover Primary",
            services=[
                ServiceCheckConfig(type="dhcp", name="DHCP Server", port=67, params={"mode": "auto", "aux_ports": [135, 445]}),
                ServiceCheckConfig(type="tcp", name="WinRM 管理", port=5985),
            ],
        ),
        DeviceTarget(
            id="web-portal",
            name="WEB-PORTAL (企業入口網站)",
            host="10.10.2.30",
            group="應用與網頁服務",
            role="web",
            ping_count=4,
            tags=["HTTPS", "Intranet"],
            notes="Nginx Reverse Proxy + Internal Portal",
            services=[
                ServiceCheckConfig(type="web", name="Portal HTTPS", port=443, params={"url": "https://portal.corp.local/health", "keyword": "OK"}),
                ServiceCheckConfig(type="web", name="HTTP Redirect", port=80, params={"scheme": "http", "expected_status": [200, 301, 302]}),
            ],
        ),
        DeviceTarget(
            id="web-erp",
            name="WEB-ERP01 (ERP 系統前端)",
            host="10.10.2.35",
            group="應用與網頁服務",
            role="web",
            ping_count=4,
            ping_warn_ms=80.0,
            tags=["ERP", "HTTPS"],
            notes="ERP Web Frontend",
            services=[
                ServiceCheckConfig(type="web", name="ERP HTTPS", port=443, params={"url": "https://erp.corp.local/", "ssl_warn_days": 30}),
                ServiceCheckConfig(type="tcp", name="SSH 管理", port=22, params={"grab_banner": True}),
            ],
        ),
        DeviceTarget(
            id="db-pg01",
            name="DB-PG01 (PostgreSQL 主庫)",
            host="10.10.3.50",
            group="資料庫叢集",
            role="database",
            ping_count=4,
            tags=["PostgreSQL", "Primary"],
            notes="NetSeat & Portal Primary DB",
            services=[
                ServiceCheckConfig(type="db", name="PostgreSQL", port=5432, params={"engine": "postgresql"}),
                ServiceCheckConfig(type="tcp", name="SSH", port=22),
            ],
        ),
        DeviceTarget(
            id="db-mssql01",
            name="DB-MSSQL01 (ERP 資料庫)",
            host="10.10.3.51",
            group="資料庫叢集",
            role="database",
            ping_count=4,
            tags=["MSSQL", "ERP"],
            notes="Microsoft SQL Server 2022",
            services=[
                ServiceCheckConfig(type="db", name="MSSQL Server", port=1433, params={"engine": "mssql"}),
                ServiceCheckConfig(type="tcp", name="RDP 遠端桌面", port=3389),
            ],
        ),
        DeviceTarget(
            id="db-mysql01",
            name="DB-MYSQL01 (CRM DB & Redis)",
            host="10.10.3.52",
            group="資料庫叢集",
            role="database",
            ping_count=4,
            tags=["MySQL", "Redis"],
            notes="CRM MariaDB + Cache",
            services=[
                ServiceCheckConfig(type="db", name="MySQL/MariaDB", port=3306, params={"engine": "mysql"}),
                ServiceCheckConfig(type="db", name="Redis Cache", port=6379, params={"engine": "redis"}),
            ],
        ),
        DeviceTarget(
            id="fw-edge01",
            name="FW-EDGE01 (邊界防火牆)",
            host="10.10.0.1",
            group="網路設備",
            role="network",
            ping_count=4,
            tags=["Firewall", "Gateway"],
            notes="Edge Firewall & VPN Gateway",
            services=[
                ServiceCheckConfig(type="web", name="管理介面 HTTPS", port=8443, params={"scheme": "https"}),
                ServiceCheckConfig(type="tcp", name="SSH 管理", port=22),
            ],
        ),
        DeviceTarget(
            id="sw-core01",
            name="SW-CORE01 (核心交換器)",
            host="10.10.0.2",
            group="網路設備",
            role="network",
            ping_count=4,
            tags=["Switch", "Core"],
            notes="Aruba CX Core Switch",
            services=[
                ServiceCheckConfig(type="tcp", name="SSH & HTTPS API", params={"ports": [22, 443]}),
            ],
        ),
    ]


async def _run_demo_scan(targets: List[DeviceTarget]) -> List[DeviceCheckReport]:
    await asyncio.sleep(0.25)
    reports: List[DeviceCheckReport] = []

    for idx, t in enumerate(targets):
        base_rtt = round(random.uniform(0.8, 3.8), 2)
        ping_status = "ok"
        loss_pct = 0.0
        sent = t.ping_count
        received = sent

        # Inject realistic warning / degraded scenarios on specific demo devices
        if t.id == "web-erp":
            base_rtt = round(random.uniform(95.0, 128.0), 2)
            rtts = [round(base_rtt + random.uniform(-12.0, 18.0), 2) for _ in range(sent)]
            ping_status = "warn"
            ping_msg = f"平均延遲偏高 ({round(sum(rtts)/len(rtts), 2)}ms >= {t.ping_warn_ms}ms)"
        else:
            rtts = [round(max(0.3, base_rtt + random.uniform(-0.4, 0.8)), 2) for _ in range(sent)]
            avg_v = round(sum(rtts) / len(rtts), 2)
            jit_v = compute_jitter(rtts)
            ping_msg = f"正常 (avg {avg_v}ms, jitter {jit_v}ms, loss 0.0%)"

        ping_res = PingResult(
            enabled=t.ping_enabled,
            status=ping_status if t.ping_enabled else "skipped",
            sent=sent if t.ping_enabled else 0,
            received=received if t.ping_enabled else 0,
            packet_loss_pct=loss_pct,
            min_ms=min(rtts) if t.ping_enabled else None,
            avg_ms=round(sum(rtts) / len(rtts), 2) if t.ping_enabled else None,
            max_ms=max(rtts) if t.ping_enabled else None,
            jitter_ms=compute_jitter(rtts) if t.ping_enabled else None,
            rtts_ms=rtts if t.ping_enabled else [],
            message=ping_msg if t.ping_enabled else "未啟用 Ping",
        )

        svc_results: List[ServiceCheckResult] = []
        for s in t.services:
            lat = round(random.uniform(1.8, 18.5), 2)
            stype = s.type.lower()
            if stype == "ad":
                if t.id == "dc-02":
                    svc_results.append(
                        ServiceCheckResult(
                            name=s.resolved_name(),
                            type="ad",
                            status="warn",
                            latency_ms=lat,
                            port=389,
                            message="AD 服務埠正常，但 LDAPS(636) 憑證將於 14 天後到期",
                            details={"sub_ports": {"389": {"open": True}, "636": {"open": True, "days_remaining": 14}, "88": {"open": True}, "445": {"open": True}}},
                        )
                    )
                else:
                    svc_results.append(
                        ServiceCheckResult(
                            name=s.resolved_name(),
                            type="ad",
                            status="ok",
                            latency_ms=lat,
                            port=389,
                            message="AD 正常 (4/4 埠通過: LDAP(389), LDAPS(636), Kerberos(88), SMB/SYSVOL(445)) | DC=corp,DC=local",
                            details={"naming_context": "DC=corp,DC=local"},
                        )
                    )
            elif stype == "dns":
                q = s.params.get("query", "corp.local")
                qt = s.params.get("record_type", "A")
                ans = "10.10.1.10" if qt == "A" else "dc01.corp.local:389"
                svc_results.append(
                    ServiceCheckResult(
                        name=s.resolved_name(),
                        type="dns",
                        status="ok",
                        latency_ms=round(random.uniform(1.1, 5.2), 2),
                        port=s.port or 53,
                        message=f"{q} [{qt}] -> {ans} ({round(random.uniform(1.1, 5.2), 2)}ms)",
                        details={"query": q, "record_type": qt, "rcode_name": "NOERROR", "answers": [ans]},
                    )
                )
            elif stype == "dhcp":
                svc_results.append(
                    ServiceCheckResult(
                        name=s.resolved_name(),
                        type="dhcp",
                        status="ok",
                        latency_ms=lat,
                        port=67,
                        message="DHCP UDP:67 無拒絕回應且輔助埠 (135,445) 正常",
                        details={"mode": "auto"},
                    )
                )
            elif stype == "web":
                is_https = (
                    s.port in (443, 8443)
                    or str(s.params.get("scheme", "")).lower() == "https"
                    or str(s.params.get("url", "")).lower().startswith("https://")
                )
                if is_https:
                    ssl_days = 182 if t.id != "web-erp" else 21
                    st = "warn" if ssl_days <= 30 else "ok"
                    msg = (
                        f"HTTP 200 OK ({lat}ms) | SSL 剩餘 {ssl_days} 天"
                        if st == "ok"
                        else f"HTTP 200 ({lat}ms) — SSL 憑證將於 {ssl_days} 天後到期"
                    )
                    details = {"status_code": 200, "tls": {"days_remaining": ssl_days, "tls_version": "TLSv1.3"}}
                else:
                    st = "ok"
                    msg = f"HTTP 301 Moved Permanently ({lat}ms)"
                    details = {"status_code": 301}
                svc_results.append(
                    ServiceCheckResult(
                        name=s.resolved_name(),
                        type="web",
                        status=st,
                        latency_ms=lat,
                        port=s.port or (443 if is_https else 80),
                        message=msg,
                        details=details,
                    )
                )
            elif stype == "db":
                eng = str(s.params.get("engine", "postgresql")).lower()
                if t.id == "db-mysql01" and eng == "redis":
                    svc_results.append(
                        ServiceCheckResult(
                            name=s.resolved_name(),
                            type="db",
                            status="down",
                            latency_ms=round(random.uniform(2.0, 6.0), 2),
                            port=6379,
                            message="DB (redis) 連線被拒絕 (10.10.3.52:6379)",
                            details={"engine": "redis", "port": 6379},
                        )
                    )
                else:
                    ver_map = {
                        "postgresql": "PostgreSQL 握手正常 (SSL 支援)",
                        "mssql": "MSSQL TDS 正常 (v16.0.4135)",
                        "mysql": "MySQL/MariaDB 正常 (v10.11.8-MariaDB)",
                        "redis": "Redis PING -> +PONG 正常",
                    }
                    svc_results.append(
                        ServiceCheckResult(
                            name=s.resolved_name(),
                            type="db",
                            status="ok",
                            latency_ms=lat,
                            port=s.port or 5432,
                            message=f"{ver_map.get(eng, f'DB ({eng}) 正常')} ({lat}ms)",
                            details={"engine": eng, "port": s.port or 5432},
                        )
                    )
            else:
                ports = s.params.get("ports")
                msg = (
                    f"全部開啟 ({len(ports)}/{len(ports)}): {','.join(map(str, ports))}"
                    if ports
                    else f"TCP:{s.port or 80} 開啟 ({lat}ms)"
                )
                svc_results.append(
                    ServiceCheckResult(
                        name=s.resolved_name(),
                        type="tcp",
                        status="ok",
                        latency_ms=lat,
                        port=s.port or (ports[0] if ports else 80),
                        message=msg,
                    )
                )

        overall = compute_device_status(ping_res, svc_results)
        reports.append(
            DeviceCheckReport(
                id=t.id,
                name=t.name,
                host=t.host,
                group=t.group,
                role=t.role,
                status=overall,
                ping=ping_res,
                services=svc_results,
                checked_at=_iso_now(),
                duration_ms=round(random.uniform(45.0, 210.0), 2),
                tags=list(t.tags),
                notes=t.notes,
            )
        )
    return reports
