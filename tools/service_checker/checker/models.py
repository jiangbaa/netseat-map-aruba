"""Data models and JSON/YAML/CSV configuration loader & saver."""

from __future__ import annotations

import csv
import json
import os
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional


VALID_SERVICE_TYPES = {"ad", "dhcp", "dns", "web", "db", "tcp"}

DEFAULT_PORTS: Dict[str, int] = {
    "ad": 389,
    "dhcp": 67,
    "dns": 53,
    "web": 443,
    "db": 5432,
    "tcp": 80,
}

DB_ENGINE_DEFAULT_PORTS: Dict[str, int] = {
    "postgresql": 5432,
    "postgres": 5432,
    "mysql": 3306,
    "mariadb": 3306,
    "mssql": 1433,
    "sqlserver": 1433,
    "oracle": 1521,
    "redis": 6379,
    "mongodb": 27017,
    "mongo": 27017,
}


@dataclass
class ServiceCheckConfig:
    """Configuration for a single service probe attached to a device."""

    type: str  # ad | dhcp | dns | web | db | tcp
    name: str = ""
    port: Optional[int] = None
    timeout: Optional[float] = None
    enabled: bool = True
    params: Dict[str, Any] = field(default_factory=dict)

    def resolved_name(self) -> str:
        if self.name:
            return self.name
        t = self.type.lower()
        if t == "db":
            eng = str(self.params.get("engine", "db")).upper()
            p = self.port or DB_ENGINE_DEFAULT_PORTS.get(eng.lower(), 5432)
            return f"DB-{eng}:{p}"
        if t == "web":
            url = self.params.get("url")
            if url:
                return f"Web ({url})"
            scheme = self.params.get("scheme", "https" if self.port == 443 else "http")
            return f"Web-{scheme.upper()}:{self.port or (443 if scheme == 'https' else 80)}"
        if t == "tcp":
            ports = self.params.get("ports")
            if ports:
                return f"TCP:{','.join(str(x) for x in ports)}"
            return f"TCP:{self.port or 80}"
        if t == "dns":
            q = self.params.get("query", "")
            return f"DNS:{self.port or 53}" + (f" ({q})" if q else "")
        if t == "ad":
            return "Active Directory"
        if t == "dhcp":
            return f"DHCP:{self.port or 67}"
        return t.upper()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "name": self.name,
            "port": self.port,
            "timeout": self.timeout,
            "enabled": self.enabled,
            "params": self.params,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ServiceCheckConfig":
        raw = dict(data)
        svc_type = str(raw.pop("type", "tcp")).strip().lower()
        if svc_type in ("http", "https"):
            params = dict(raw.pop("params", {}) or {})
            params.setdefault("scheme", svc_type)
            svc_type = "web"
        else:
            params = dict(raw.pop("params", {}) or {})

        name = str(raw.pop("name", "") or "").strip()
        port_val = raw.pop("port", None)
        port = int(port_val) if port_val not in (None, "") else None
        timeout_val = raw.pop("timeout", None)
        timeout = float(timeout_val) if timeout_val not in (None, "") else None
        enabled = bool(raw.pop("enabled", True))

        # Merge any extra top-level shorthand keys (e.g. url, engine, query, ports) into params
        for k, v in raw.items():
            if v is not None:
                params.setdefault(k, v)

        return cls(
            type=svc_type,
            name=name,
            port=port,
            timeout=timeout,
            enabled=enabled,
            params=params,
        )


@dataclass
class DeviceTarget:
    """A host/device target with Ping configuration and list of service checks."""

    id: str
    name: str
    host: str
    group: str = "General"
    role: str = "server"
    ping_enabled: bool = True
    ping_count: int = 4
    ping_warn_ms: float = 100.0
    loss_warn_pct: float = 1.0
    tags: List[str] = field(default_factory=list)
    notes: str = ""
    services: List[ServiceCheckConfig] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "host": self.host,
            "group": self.group,
            "role": self.role,
            "ping_enabled": self.ping_enabled,
            "ping_count": self.ping_count,
            "ping_warn_ms": self.ping_warn_ms,
            "loss_warn_pct": self.loss_warn_pct,
            "tags": list(self.tags),
            "notes": self.notes,
            "services": [s.to_dict() for s in self.services],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any], index: int = 1) -> "DeviceTarget":
        host = str(data.get("host") or data.get("ip") or "").strip()
        name = str(data.get("name") or host or f"Device-{index}").strip()
        dev_id = str(data.get("id") or f"dev-{index:03d}").strip()
        services_raw = data.get("services") or []
        services = [
            s if isinstance(s, ServiceCheckConfig) else ServiceCheckConfig.from_dict(s)
            for s in services_raw
        ]
        tags_raw = data.get("tags") or []
        if isinstance(tags_raw, str):
            tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
        else:
            tags = [str(t).strip() for t in tags_raw if str(t).strip()]
        return cls(
            id=dev_id,
            name=name,
            host=host,
            group=str(data.get("group") or "General").strip(),
            role=str(data.get("role") or "server").strip(),
            ping_enabled=bool(data.get("ping_enabled", True)),
            ping_count=int(data.get("ping_count", 4)),
            ping_warn_ms=float(data.get("ping_warn_ms", 100.0)),
            loss_warn_pct=float(data.get("loss_warn_pct", 1.0)),
            tags=tags,
            notes=str(data.get("notes") or "").strip(),
            services=services,
        )


@dataclass
class PingResult:
    """Result of an ICMP ping probe."""

    enabled: bool = True
    status: str = "skipped"  # ok | warn | down | skipped | error
    sent: int = 0
    received: int = 0
    packet_loss_pct: float = 0.0
    min_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None
    jitter_ms: Optional[float] = None
    rtts_ms: List[float] = field(default_factory=list)
    message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ServiceCheckResult:
    """Result of an individual service check."""

    name: str
    type: str
    status: str  # ok | warn | down | skipped | error
    latency_ms: Optional[float] = None
    port: Optional[int] = None
    message: str = ""
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DeviceCheckReport:
    """Aggregated check result for a single device."""

    id: str
    name: str
    host: str
    group: str
    role: str
    status: str  # ok | warn | down
    ping: PingResult
    services: List[ServiceCheckResult]
    checked_at: str
    duration_ms: float
    tags: List[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "host": self.host,
            "group": self.group,
            "role": self.role,
            "status": self.status,
            "ping": self.ping.to_dict(),
            "services": [s.to_dict() for s in self.services],
            "checked_at": self.checked_at,
            "duration_ms": self.duration_ms,
            "tags": list(self.tags),
            "notes": self.notes,
        }


@dataclass
class ScanSummary:
    """Complete snapshot of a concurrent multi-device scan run."""

    scan_id: str
    started_at: str
    finished_at: str
    duration_ms: float
    mode: str  # live | demo
    total_devices: int
    devices_ok: int
    devices_warn: int
    devices_down: int
    total_services: int
    services_ok: int
    services_warn: int
    services_down: int
    avg_ping_ms: Optional[float]
    results: List[DeviceCheckReport]
    local_network: Optional[Dict[str, Any]] = None
    diagnosis: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "duration_ms": self.duration_ms,
            "mode": self.mode,
            "total_devices": self.total_devices,
            "devices_ok": self.devices_ok,
            "devices_warn": self.devices_warn,
            "devices_down": self.devices_down,
            "total_services": self.total_services,
            "services_ok": self.services_ok,
            "services_warn": self.services_warn,
            "services_down": self.services_down,
            "avg_ping_ms": self.avg_ping_ms,
            "local_network": self.local_network,
            "diagnosis": list(self.diagnosis),
            "results": [r.to_dict() for r in self.results],
        }


def parse_service_shorthand(spec: str) -> List[ServiceCheckConfig]:
    """Parse compact CLI/CSV service specs like 'ad;dns:corp.local;web:https://10.0.0.10;db:postgresql:5432;tcp:22,3389'."""
    configs: List[ServiceCheckConfig] = []
    if not spec or not spec.strip():
        return configs

    tokens = [tok.strip() for tok in spec.replace("|", ";").split(";") if tok.strip()]
    for tok in tokens:
        low = tok.lower()
        if low == "ad":
            configs.append(ServiceCheckConfig(type="ad", name="Active Directory"))
        elif low.startswith("ad:"):
            ports_str = tok[3:].strip()
            ports = [int(p.strip()) for p in ports_str.split(",") if p.strip().isdigit()]
            configs.append(
                ServiceCheckConfig(
                    type="ad",
                    name="Active Directory",
                    params={"ports": ports} if ports else {},
                )
            )
        elif low == "dhcp":
            configs.append(ServiceCheckConfig(type="dhcp", name="DHCP", port=67))
        elif low.startswith("dhcp:"):
            rest = tok[5:].strip()
            params: Dict[str, Any] = {}
            if rest in ("auto", "discover", "udp_probe", "tcp"):
                params["mode"] = rest
            elif rest.isdigit():
                params["aux_ports"] = [int(rest)]
            else:
                params["aux_ports"] = [int(p) for p in rest.split(",") if p.strip().isdigit()]
            configs.append(ServiceCheckConfig(type="dhcp", name="DHCP", port=67, params=params))
        elif low == "dns":
            configs.append(ServiceCheckConfig(type="dns", name="DNS", port=53))
        elif low.startswith("dns:"):
            rest = tok[4:].strip()
            parts = rest.split(":")
            query = parts[0].strip() if parts else "example.com"
            qtype = parts[1].strip().upper() if len(parts) > 1 and parts[1].strip() else "A"
            configs.append(
                ServiceCheckConfig(
                    type="dns",
                    name=f"DNS ({query})",
                    port=53,
                    params={"query": query, "record_type": qtype},
                )
            )
        elif low.startswith("web:") or low.startswith("http://") or low.startswith("https://"):
            url_or_port = tok[4:].strip() if low.startswith("web:") else tok.strip()
            if url_or_port.startswith(("http://", "https://")):
                configs.append(
                    ServiceCheckConfig(
                        type="web",
                        name=f"Web ({url_or_port})",
                        params={"url": url_or_port},
                    )
                )
            elif url_or_port.isdigit():
                p = int(url_or_port)
                scheme = "https" if p in (443, 8443) else "http"
                configs.append(
                    ServiceCheckConfig(
                        type="web",
                        name=f"Web-{scheme.upper()}:{p}",
                        port=p,
                        params={"scheme": scheme},
                    )
                )
            else:
                configs.append(
                    ServiceCheckConfig(
                        type="web",
                        name=f"Web ({url_or_port})",
                        params={"path": url_or_port if url_or_port.startswith("/") else f"/{url_or_port}"},
                    )
                )
        elif low == "web":
            configs.append(ServiceCheckConfig(type="web", name="Web-HTTP:80", port=80, params={"scheme": "http"}))
        elif low.startswith("db:"):
            parts = tok[3:].strip().split(":")
            engine = parts[0].strip().lower() if parts and parts[0].strip() else "postgresql"
            port = (
                int(parts[1].strip())
                if len(parts) > 1 and parts[1].strip().isdigit()
                else DB_ENGINE_DEFAULT_PORTS.get(engine, 5432)
            )
            configs.append(
                ServiceCheckConfig(
                    type="db",
                    name=f"DB-{engine.upper()}:{port}",
                    port=port,
                    params={"engine": engine},
                )
            )
        elif low.startswith("tcp:"):
            ports_str = tok[4:].strip()
            for p_str in ports_str.split(","):
                p_str = p_str.strip()
                if p_str.isdigit():
                    p = int(p_str)
                    configs.append(ServiceCheckConfig(type="tcp", name=f"TCP:{p}", port=p))
        elif low.isdigit():
            p = int(low)
            configs.append(ServiceCheckConfig(type="tcp", name=f"TCP:{p}", port=p))
        else:
            # Fallback: try host-less tcp or named service
            configs.append(ServiceCheckConfig(type="tcp", name=tok, port=80))
    return configs


def load_targets_from_file(path: str | Path) -> List[DeviceTarget]:
    """Load device targets from .json, .yaml/.yml (if PyYAML installed), or .csv."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"找不到設定檔：{p}")

    ext = p.suffix.lower()
    if ext == ".csv":
        return _load_targets_csv(p)
    if ext in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "讀取 YAML 設定檔需要安裝 PyYAML（pip install pyyaml），或改用內建支援的 .json / .csv 格式。"
            ) from exc
        with p.open("r", encoding="utf-8-sig") as f:
            raw = yaml.safe_load(f)
    else:
        with p.open("r", encoding="utf-8-sig") as f:
            raw = json.load(f)

    if isinstance(raw, dict):
        items = raw.get("devices") or raw.get("targets") or []
    elif isinstance(raw, list):
        items = raw
    else:
        raise ValueError("設定檔格式錯誤：根節點須為陣列或包含 devices/targets 鍵的物件。")

    return [DeviceTarget.from_dict(item, idx + 1) for idx, item in enumerate(items)]


def _load_targets_csv(path: Path) -> List[DeviceTarget]:
    targets: List[DeviceTarget] = []
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for idx, row in enumerate(reader, start=1):
            host = (row.get("host") or row.get("ip") or "").strip()
            if not host or host.startswith("#"):
                continue
            name = (row.get("name") or host).strip()
            dev_id = (row.get("id") or f"dev-{idx:03d}").strip()
            group = (row.get("group") or "General").strip()
            role = (row.get("role") or "server").strip()
            ping_enabled = (row.get("ping_enabled") or "true").strip().lower() not in ("false", "0", "no")
            ping_count = int((row.get("ping_count") or "4").strip() or "4")
            ping_warn_ms = float((row.get("ping_warn_ms") or "100").strip() or "100")
            services_spec = (row.get("services") or "").strip()
            services = parse_service_shorthand(services_spec)
            notes = (row.get("notes") or "").strip()
            tags_str = (row.get("tags") or "").strip()
            tags = [t.strip() for t in tags_str.split(",") if t.strip()]
            targets.append(
                DeviceTarget(
                    id=dev_id,
                    name=name,
                    host=host,
                    group=group,
                    role=role,
                    ping_enabled=ping_enabled,
                    ping_count=ping_count,
                    ping_warn_ms=ping_warn_ms,
                    tags=tags,
                    notes=notes,
                    services=services,
                )
            )
    return targets


def save_targets_to_file(path: str | Path, targets: List[DeviceTarget]) -> None:
    """Persist targets back to JSON (or YAML if PyYAML installed)."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {"devices": [t.to_dict() for t in targets]}
    ext = p.suffix.lower()
    if ext in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore

            with p.open("w", encoding="utf-8") as f:
                yaml.safe_dump(payload, f, allow_unicode=True, sort_keys=False)
            return
        except ImportError:
            pass
    # Default JSON persistence (atomic write)
    tmp = Path(f"{p}.tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
    os.replace(tmp, p)
