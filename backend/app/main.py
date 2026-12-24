"""NetSeat Map FastAPI 主程式：提供完整的 5 大核心模組 REST API、樓層圖上傳(含 CAD DXF 轉 SVG)、
L2/L3 拓撲、機房機櫃視圖、埠位遠端控制、RCA 根因分析、資安阻斷、監控/日誌整合與報表匯出。"""

from __future__ import annotations

import asyncio
import csv
import io
import re
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .config import settings
from .database import db
from .models import (
    ApLedControlRequest,
    ApSshExecRequest,
    ClientReportRequest,
    DeviceCreateRequest,
    DeviceStatusSimRequest,
    InfraAssetUpdateRequest,
    PoeBounceRequest,
    PortAdminStateRequest,
    PortQuarantineRequest,
    SeatCreateRequest,
    SeatUpdateRequest,
    SystemSettingsUpdateRequest,
    TriggerScanRequest,
    VlanChangeRequest,
    WirelessClientTraceRequest,
)
from .services.discovery_service import DiscoveryService
from .services.dxf_converter import dxf_to_svg
from .services.graylog_client import send_gelf_log
from .services.webhook_alert import send_alert_webhook
from .services.wireless_diag_service import (
    WirelessDiagService,
    build_diagnostic_commands,
    normalize_mac,
    parse_client_query,
)

STATIC_DIR = Path(__file__).resolve().parents[1] / "static"
UPLOAD_DIR = Path(settings.upload_dir)

SEAT_TOPOLOGY_SQL = """
SELECT
    s.seat_id,
    s.floor,
    s.zone,
    s.seat_type,
    s.pos_x,
    s.pos_y,
    s.jack_id,
    s.expected_mac,
    e.emp_id,
    e.name AS emp_name,
    e.dept,
    e.title,
    e.ext_number,
    e.email,
    e.ad_account,
    p.idf_room,
    p.rack_name,
    p.patch_panel_pos,
    p.switch_id,
    p.switch_port,
    nd.hostname AS switch_hostname,
    nd.mgmt_ip AS switch_mgmt_ip,
    nd.vendor AS switch_vendor,
    nd.model AS switch_model,
    nd.device_status AS switch_status,
    ab.port_role,
    ab.port_description,
    ab.mac_address,
    ab.mac_vendor,
    ab.ip_address,
    ab.dhcp_hostname,
    ab.vlan,
    COALESCE(ab.admin_status, 'up') AS admin_status,
    COALESCE(ab.port_status, 'unpatched') AS port_status,
    ab.speed_mbps,
    ab.rx_mbps,
    ab.tx_mbps,
    ab.utilization_pct,
    ab.packet_loss_pct,
    ab.crc_errors,
    ab.lldp_device_type,
    ab.lldp_neighbor,
    ab.poe_status,
    ab.poe_watts,
    ab.quarantined AS quarantined,
    ab.anomaly_flag AS anomaly_flag,
    ab.anomaly_reason,
    ab.last_seen
FROM seats s
LEFT JOIN employees e ON e.seat_id = s.seat_id
LEFT JOIN patch_panels p ON p.jack_id = s.jack_id
LEFT JOIN network_devices nd ON nd.switch_id = p.switch_id
LEFT JOIN active_bindings ab ON ab.switch_id = p.switch_id AND ab.switch_port = p.switch_port
"""

FLOOR_ORDER = {"Area-A": 1, "Area-B": 2}

discovery_service: DiscoveryService | None = None
wireless_diag_service: WirelessDiagService | None = None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalize_row(row: dict[str, Any]) -> dict[str, Any]:
    """統一 PostgreSQL 與 SQLite 回傳的欄位型別並計算座位健康燈號。"""
    out = dict(row)
    out["anomaly_flag"] = bool(out.get("anomaly_flag"))
    out["quarantined"] = bool(out.get("quarantined"))
    for num_key in ("pos_x", "pos_y", "poe_watts", "rx_mbps", "tx_mbps", "utilization_pct", "packet_loss_pct"):
        if out.get(num_key) is not None:
            out[num_key] = float(out[num_key])
    for key in ("mac_address", "expected_mac", "ip_address", "switch_mgmt_ip", "last_seen"):
        if out.get(key) is not None:
            out[key] = str(out[key])

    if out.get("switch_status") == "down":
        out["health_status"] = "down"
        out["anomaly_reason"] = f"所屬交換器 {out.get('switch_id')} 離線"
    elif out["quarantined"]:
        out["health_status"] = "blocked"
    elif out["anomaly_flag"]:
        out["health_status"] = "anomaly"
    elif out.get("port_status") == "admin-down" or out.get("admin_status") == "down":
        out["health_status"] = "blocked"
    elif out.get("port_status") == "up":
        out["health_status"] = "normal"
    elif out.get("emp_id") or out.get("seat_type") in ("meeting", "printer"):
        out["health_status"] = "down"
    else:
        out["health_status"] = "vacant"
    return out


def _port_sort_key(port_name: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", str(port_name))]
    return tuple(nums) if nums else (9999,)


async def _background_scanner_loop() -> None:
    while True:
        await asyncio.sleep(max(60, settings.scan_interval_seconds))
        if discovery_service is not None:
            try:
                discovery_service.run_full_scan(simulate_event=False, operator="scheduler")
            except Exception:
                pass


@asynccontextmanager
async def lifespan(_: FastAPI):
    global discovery_service, wireless_diag_service
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    db.init_mock_sqlite_if_empty()
    discovery_service = DiscoveryService(db)
    wireless_diag_service = WirelessDiagService(db, discovery_service)
    task = asyncio.create_task(_background_scanner_loop())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(
    title="NetSeat Map — 企業網路座位與 L2/L3 實體拓撲系統",
    version="2.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def _no_stale_static_cache(request: Any, call_next: Any):
    response = await call_next(request)
    path = request.url.path
    if path == "/" or path.endswith((".html", ".js", ".css")):
        response.headers["Cache-Control"] = "no-cache, must-revalidate"
    return response


@app.get("/api/health")
def health_check() -> dict[str, Any]:
    total_floors = db.fetch_one("SELECT COUNT(*) AS c FROM floorplans") or {"c": 0}
    total_seats = db.fetch_one("SELECT COUNT(*) AS c FROM seats") or {"c": 0}
    total_emps = db.fetch_one("SELECT COUNT(*) AS c FROM employees") or {"c": 0}
    total_devs = db.fetch_one("SELECT COUNT(*) AS c FROM network_devices") or {"c": 0}
    rogues = db.fetch_one("SELECT COUNT(*) AS c FROM active_bindings WHERE anomaly_flag = ?", (True if db.is_postgres else 1,)) or {"c": 0}
    return {
        "status": "ok",
        "version": "2.0.0",
        "discovery_mode": settings.discovery_mode,
        "database_engine": "postgresql" if db.is_postgres else "sqlite-mock",
        "scan_interval_seconds": settings.scan_interval_seconds,
        "environment_summary": {
            "floors_units": int(total_floors["c"]),
            "total_seats": int(total_seats["c"]),
            "total_employees": int(total_emps["c"]),
            "total_devices": int(total_devs["c"]),
            "active_rogues": int(rogues["c"]),
        },
        "integrations": {
            "zabbix_url": settings.zabbix_url or "未設定（模擬模式）",
            "zabbix_enabled": db.get_setting("zabbix_enabled", "true").lower() == "true",
            "graylog_gelf_url": settings.graylog_gelf_url or "未設定（本機預覽模式）",
            "graylog_enabled": db.get_setting("graylog_enabled", "true").lower() == "true",
            "win2025_dc": settings.win_ad_host or "未設定",
            "palo_alto_host": settings.palo_alto_host or "未設定",
        },
    }


# =============================================================================
# 1. 空間與樓層平面圖 API（含 PNG/SVG/JPG/CAD DXF 匯入與持久化）
# =============================================================================

@app.get("/api/floors")
def list_floors() -> list[dict[str, Any]]:
    floors = db.fetch_all("SELECT * FROM floorplans")
    floors.sort(key=lambda x: FLOOR_ORDER.get(x["floor"], 99))
    for fl in floors:
        seats = [_normalize_row(r) for r in db.fetch_all(SEAT_TOPOLOGY_SQL + " WHERE s.floor = ?", (fl["floor"],))]
        aps = db.fetch_all(
            "SELECT switch_id, hostname, mgmt_ip, model, device_status, pos_x, pos_y, connected_clients, parent_device_id, parent_port "
            "FROM network_devices WHERE floor = ? AND device_role = 'wireless_ap' ORDER BY switch_id",
            (fl["floor"],),
        )
        for ap in aps:
            ap["mgmt_ip"] = str(ap["mgmt_ip"]) if ap.get("mgmt_ip") is not None else None
            ap["pos_x"] = float(ap["pos_x"]) if ap.get("pos_x") is not None else 50.0
            ap["pos_y"] = float(ap["pos_y"]) if ap.get("pos_y") is not None else 50.0
            ap_port = db.fetch_one(
                "SELECT poe_watts, poe_status, port_status, rx_mbps, tx_mbps FROM active_bindings WHERE switch_id = ? AND switch_port = ?",
                (ap["parent_device_id"], ap["parent_port"]),
            )
            ap["poe_watts"] = float(ap_port["poe_watts"]) if ap_port and ap_port.get("poe_watts") else 0.0
            ap["poe_status"] = ap_port["poe_status"] if ap_port else "off"
            ap["port_status"] = ap_port["port_status"] if ap_port else "down"

        fl["aps"] = aps
        fl["stats"] = {
            "total": len(seats),
            "employees": sum(1 for s in seats if s.get("emp_id")),
            "normal": sum(1 for s in seats if s["health_status"] == "normal"),
            "anomaly": sum(1 for s in seats if s["health_status"] == "anomaly"),
            "blocked": sum(1 for s in seats if s["health_status"] == "blocked"),
            "down": sum(1 for s in seats if s["health_status"] == "down"),
            "vacant": sum(1 for s in seats if s["health_status"] == "vacant"),
            "ap_count": len(aps),
            "wireless_clients": sum(int(a.get("connected_clients") or 0) for a in aps),
        }
    return floors


@app.post("/api/floors/{floor}/image")
async def upload_floorplan_image(floor: str, file: UploadFile = File(...)) -> dict[str, Any]:
    """上傳樓層平面圖（支援 PNG、JPG、SVG 與 CAD .dxf 自動轉 SVG）並持久化儲存。"""
    exists = db.fetch_one("SELECT floor FROM floorplans WHERE floor = ?", (floor,))
    if not exists:
        raise HTTPException(status_code=404, detail=f"找不到樓層單位 {floor}")

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    orig_name = file.filename or "floorplan.png"
    ext = Path(orig_name).suffix.lower()
    raw_bytes = await file.read()
    safe_floor = re.sub(r"[^A-Za-z0-9_-]", "_", floor)

    if ext == ".dxf":
        svg_text = dxf_to_svg(raw_bytes.decode("utf-8", errors="ignore"))
        out_name = f"floor_{safe_floor}.svg"
        (UPLOAD_DIR / out_name).write_text(svg_text, encoding="utf-8")
        converted = True
    elif ext in (".png", ".jpg", ".jpeg", ".svg", ".webp"):
        out_name = f"floor_{safe_floor}{ext}"
        (UPLOAD_DIR / out_name).write_bytes(raw_bytes)
        converted = False
    else:
        raise HTTPException(status_code=400, detail="僅支援 PNG / JPG / SVG / CAD (.dxf) 平面圖格式")

    image_url = f"/static/uploads/{out_name}?t={int(datetime.now().timestamp())}"
    db.execute("UPDATE floorplans SET image_url = ?, updated_at = ? WHERE floor = ?", (image_url, _now_iso(), floor))
    assert discovery_service is not None
    discovery_service.log_audit(
        "floorplan_upload",
        "it-admin",
        floor,
        f"上傳 {floor} 樓層平面圖 ({orig_name}{' -> 自動轉換為 SVG' if converted else ''})",
        "info",
    )
    return {"status": "ok", "floor": floor, "image_url": image_url, "dxf_converted": converted}


@app.delete("/api/floors/{floor}/image")
def reset_floorplan_image(floor: str) -> dict[str, Any]:
    """恢復使用系統內建的建築向量平面圖。"""
    db.execute("UPDATE floorplans SET image_url = NULL, updated_at = ? WHERE floor = ?", (_now_iso(), floor))
    return {"status": "ok", "floor": floor, "image_url": None}


# =============================================================================
# 2. 座位、人員與資訊插座 CRUD + 雙向搜尋 API
# =============================================================================

@app.get("/api/seats")
def list_seats(
    floor: str | None = Query(default=None),
    dept: str | None = Query(default=None),
    vlan: int | None = Query(default=None),
    q: str | None = Query(default=None, description="雙向反查：姓名/分機/座位/資訊座/IP/MAC/Switch Port"),
    status: str | None = Query(default=None),
) -> list[dict[str, Any]]:
    if floor:
        rows = db.fetch_all(SEAT_TOPOLOGY_SQL + " WHERE s.floor = ? ORDER BY s.seat_id", (floor,))
    else:
        rows = db.fetch_all(SEAT_TOPOLOGY_SQL + " ORDER BY s.floor, s.seat_id")

    items = [_normalize_row(r) for r in rows]
    if status and status != "all":
        items = [it for it in items if it["health_status"] == status]
    if dept and dept != "all":
        items = [it for it in items if (it.get("dept") or "") == dept]
    if vlan is not None:
        items = [it for it in items if it.get("vlan") == vlan]

    if q:
        needle = q.strip().lower()
        searchable = (
            "seat_id", "floor", "zone", "emp_id", "emp_name", "dept", "ext_number", "ad_account",
            "jack_id", "patch_panel_pos", "switch_id", "switch_port", "mac_address", "expected_mac",
            "ip_address", "dhcp_hostname", "lldp_neighbor",
        )
        items = [it for it in items if any(needle in str(it.get(f) or "").lower() for f in searchable)]
    return items


@app.get("/api/seats/{seat_id}")
def get_seat(seat_id: str) -> dict[str, Any]:
    row = db.fetch_one(SEAT_TOPOLOGY_SQL + " WHERE s.seat_id = ?", (seat_id,))
    if not row:
        raise HTTPException(status_code=404, detail=f"找不到座位 {seat_id}")
    return _normalize_row(row)


@app.post("/api/seats")
def create_seat(payload: SeatCreateRequest) -> dict[str, Any]:
    exists = db.fetch_one("SELECT seat_id FROM seats WHERE seat_id = ?", (payload.seat_id,))
    if exists:
        raise HTTPException(status_code=409, detail=f"座位 {payload.seat_id} 已存在")
    now = _now_iso()
    fl = db.fetch_one("SELECT idf_room FROM floorplans WHERE floor = ?", (payload.floor,))
    idf_room = fl["idf_room"] if fl else f"{payload.floor}-IDF"

    if payload.jack_id and payload.switch_id and payload.switch_port:
        db.execute(
            """INSERT INTO patch_panels (jack_id, idf_room, patch_panel_pos, switch_id, switch_port, notes)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT (jack_id) DO UPDATE SET
               patch_panel_pos = EXCLUDED.patch_panel_pos, switch_id = EXCLUDED.switch_id, switch_port = EXCLUDED.switch_port""",
            (payload.jack_id, idf_room, payload.patch_panel_pos or "PP2-NEW", payload.switch_id, payload.switch_port, f"座位 {payload.seat_id}"),
        )

    db.execute(
        "INSERT INTO seats (seat_id, floor, zone, seat_type, pos_x, pos_y, jack_id, expected_mac, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (payload.seat_id, payload.floor, payload.zone, payload.seat_type, payload.pos_x, payload.pos_y, payload.jack_id, payload.expected_mac, now),
    )
    assert discovery_service is not None
    discovery_service.log_audit(
        "seat_create",
        "it-admin",
        payload.seat_id,
        f"於 {payload.floor} ({payload.pos_x:.1f}%, {payload.pos_y:.1f}%) 新增座位節點",
        "info",
    )
    return get_seat(payload.seat_id)


@app.patch("/api/seats/{seat_id}")
def update_seat(seat_id: str, payload: SeatUpdateRequest) -> dict[str, Any]:
    existing = db.fetch_one("SELECT * FROM seats WHERE seat_id = ?", (seat_id,))
    if not existing:
        raise HTTPException(status_code=404, detail=f"找不到座位 {seat_id}")

    now = _now_iso()
    new_x = payload.pos_x if payload.pos_x is not None else existing["pos_x"]
    new_y = payload.pos_y if payload.pos_y is not None else existing["pos_y"]
    new_zone = payload.zone if payload.zone is not None else existing["zone"]
    new_type = payload.seat_type if payload.seat_type is not None else existing["seat_type"]
    new_jack = payload.jack_id if payload.jack_id is not None else existing["jack_id"]
    new_expected_mac = payload.expected_mac if payload.expected_mac is not None else existing["expected_mac"]

    if new_jack and payload.switch_id and payload.switch_port:
        fl = db.fetch_one("SELECT idf_room FROM floorplans WHERE floor = ?", (existing["floor"],))
        idf_room = fl["idf_room"] if fl else f"{existing['floor']}-IDF"
        db.execute(
            """INSERT INTO patch_panels (jack_id, idf_room, patch_panel_pos, switch_id, switch_port)
               VALUES (?, ?, ?, ?, ?)
               ON CONFLICT (jack_id) DO UPDATE SET
               patch_panel_pos = COALESCE(EXCLUDED.patch_panel_pos, patch_panels.patch_panel_pos),
               switch_id = EXCLUDED.switch_id,
               switch_port = EXCLUDED.switch_port""",
            (new_jack, idf_room, payload.patch_panel_pos, payload.switch_id, payload.switch_port),
        )

    db.execute(
        "UPDATE seats SET pos_x = ?, pos_y = ?, zone = ?, seat_type = ?, jack_id = ?, expected_mac = ?, updated_at = ? WHERE seat_id = ?",
        (new_x, new_y, new_zone, new_type, new_jack or None, new_expected_mac or None, now, seat_id),
    )

    assert discovery_service is not None
    if payload.emp_name is not None:
        current_emp = db.fetch_one("SELECT emp_id, name FROM employees WHERE seat_id = ?", (seat_id,))
        if payload.emp_name.strip() == "":
            if current_emp:
                db.execute("UPDATE employees SET seat_id = NULL, updated_at = ? WHERE emp_id = ?", (now, current_emp["emp_id"]))
                discovery_service.record_history(
                    "seat_move",
                    f"釋出座位 {seat_id}（原同仁：{current_emp['name']}）",
                    seat_id=seat_id,
                    old_value=current_emp["name"],
                    new_value="空位",
                )
        elif current_emp:
            db.execute(
                "UPDATE employees SET name = ?, dept = COALESCE(?, dept), ext_number = COALESCE(?, ext_number), updated_at = ? WHERE emp_id = ?",
                (payload.emp_name.strip(), payload.dept, payload.ext_number, now, current_emp["emp_id"]),
            )
            if current_emp["name"] != payload.emp_name.strip():
                discovery_service.record_history(
                    "seat_move",
                    f"座位 {seat_id} 變更使用人員：{current_emp['name']} → {payload.emp_name.strip()}",
                    seat_id=seat_id,
                    old_value=current_emp["name"],
                    new_value=payload.emp_name.strip(),
                )
        else:
            emp_id = payload.emp_id or f"E{int(datetime.now().timestamp()) % 9000 + 1000}"
            db.execute(
                "INSERT INTO employees (emp_id, name, dept, title, ext_number, seat_id, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (emp_id, payload.emp_name.strip(), payload.dept or "未指定部門", payload.title or "同仁", payload.ext_number, seat_id, now),
            )
            discovery_service.record_history(
                "seat_move",
                f"座位 {seat_id} 指派新同仁：{payload.emp_name.strip()}",
                seat_id=seat_id,
                old_value="空位",
                new_value=payload.emp_name.strip(),
            )

    discovery_service.log_audit(
        "seat_update",
        "it-admin",
        seat_id,
        f"更新座位 {seat_id} 座標 ({float(new_x):.1f}%, {float(new_y):.1f}%) / 資訊座與人員綁定",
        "info",
    )
    return get_seat(seat_id)


@app.delete("/api/seats/{seat_id}")
def delete_seat(seat_id: str) -> dict[str, Any]:
    existing = db.fetch_one("SELECT seat_id FROM seats WHERE seat_id = ?", (seat_id,))
    if not existing:
        raise HTTPException(status_code=404, detail=f"找不到座位 {seat_id}")
    db.execute("UPDATE employees SET seat_id = NULL WHERE seat_id = ?", (seat_id,))
    db.execute("DELETE FROM seats WHERE seat_id = ?", (seat_id,))
    assert discovery_service is not None
    discovery_service.log_audit("seat_delete", "it-admin", seat_id, f"刪除座位節點 {seat_id}", "warning")
    return {"status": "ok", "deleted": seat_id}


# =============================================================================
# 3. L2/L3 拓撲圖、機房機櫃視圖與 RCA 根因分析 API
# =============================================================================

@app.post("/api/topology/sync-lldp")
def sync_topology_from_lldp() -> dict[str, Any]:
    """透過 SNMP LLDP 與 SSH `show lldp neighbor-info` / `show lldp neighbors` 同步所有交換器與 AP 拓撲連線。"""
    assert discovery_service is not None
    return discovery_service.sync_lldp_topology(operator="it-admin")


def _parse_vlan_list(vlan_val: Any, tagged_vlans: Any) -> list[int]:
    out: set[int] = set()
    if vlan_val is not None:
        try:
            v = int(vlan_val)
            if 1 <= v <= 4094:
                out.add(v)
        except (TypeError, ValueError):
            pass
    for tok in str(tagged_vlans or "").split(","):
        tok = tok.strip()
        if tok.isdigit():
            v = int(tok)
            if 1 <= v <= 4094:
                out.add(v)
    return sorted(out)


@app.get("/api/topology")
def get_network_topology() -> dict[str, Any]:
    """回傳完整 L2/L3 網路拓撲節點與連線（整合 LLDP Switch↔Switch、Switch↔AP、Uplink/Trunk/Hub/VLAN 資訊）。"""
    assert discovery_service is not None
    try:
        discovery_service.sync_aps_from_switch_bindings()
        discovery_service.sync_switch_parents_from_lldp()
    except Exception:
        pass

    devs = db.fetch_all("SELECT * FROM network_devices ORDER BY device_role, switch_id")
    bindings = db.fetch_all("SELECT * FROM active_bindings")
    seats = [_normalize_row(r) for r in db.fetch_all(SEAT_TOPOLOGY_SQL)]

    bindings_by_sw: dict[str, list[dict[str, Any]]] = {}
    for b in bindings:
        bindings_by_sw.setdefault(b["switch_id"], []).append(b)

    seats_by_sw: dict[str, list[dict[str, Any]]] = {}
    for s in seats:
        if s.get("switch_id"):
            seats_by_sw.setdefault(s["switch_id"], []).append(s)

    dev_by_id = {d["switch_id"]: d for d in devs}
    dev_ids = set(dev_by_id.keys())
    dev_lookup: dict[str, str] = {}
    for d in devs:
        sid = d["switch_id"]
        dev_lookup[sid.lower()] = sid
        if d.get("hostname"):
            h = str(d["hostname"]).strip().lower()
            dev_lookup[h] = sid
            dev_lookup[h.split(".")[0]] = sid
        if d.get("mgmt_ip") and str(d["mgmt_ip"]) != "0.0.0.0":
            dev_lookup[str(d["mgmt_ip"]).strip()] = sid

    rank_map = {"firewall": 0, "core_switch": 1, "access_switch": 2, "wireless_ap": 3, "server": 4}
    all_vlans_set: set[int] = set()
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    parent_map: dict[str, str] = {}
    edge_pairs: set[tuple[str, str]] = set()
    undirected_edges: dict[frozenset[str], dict[str, Any]] = {}
    warn_util = float(db.get_setting("traffic_warn_pct", "75"))
    warn_loss = float(db.get_setting("packet_loss_warn_pct", "0.5"))

    for d in devs:
        sid = d["switch_id"]
        sw_ports = bindings_by_sw.get(sid, [])
        sw_seats = seats_by_sw.get(sid, [])
        raw_parent = d.get("parent_device_id")
        valid_parent = raw_parent if (raw_parent and raw_parent in dev_ids and raw_parent != sid) else None

        sw_vlans: set[int] = set()
        for p in sw_ports:
            if p.get("port_status") == "up":
                for v in _parse_vlan_list(p.get("vlan"), p.get("tagged_vlans")):
                    sw_vlans.add(v)
                    all_vlans_set.add(v)
        if d.get("ap_vlan"):
            try:
                av = int(d["ap_vlan"])
                sw_vlans.add(av)
                all_vlans_set.add(av)
            except (TypeError, ValueError):
                pass

        hub_cnt = sum(1 for p in sw_ports if p.get("port_status") == "up" and (p.get("port_role") == "hub" or (int(p.get("mac_count") or 0) >= 2 and p.get("port_role") == "access")))
        trunk_cnt = sum(1 for p in sw_ports if p.get("port_status") == "up" and p.get("port_role") == "trunk")
        uplink_cnt = sum(1 for p in sw_ports if p.get("port_status") == "up" and p.get("port_role") == "uplink")
        ap_cnt = sum(1 for p in sw_ports if p.get("port_status") == "up" and p.get("port_role") == "ap")

        node = {
            "id": sid,
            "hostname": d["hostname"],
            "mgmt_ip": str(d["mgmt_ip"]),
            "vendor": d["vendor"],
            "model": d["model"],
            "os_version": d.get("os_version"),
            "device_role": d["device_role"],
            "floor": d.get("floor"),
            "idf_room": d.get("idf_room"),
            "rack_name": d.get("rack_name"),
            "rack_unit": d.get("rack_unit"),
            "parent_device_id": valid_parent,
            "effective_parent_id": valid_parent,
            "uplink_port": d.get("uplink_port"),
            "parent_port": d.get("parent_port"),
            "device_status": d.get("device_status") or "up",
            "cpu_pct": float(d.get("cpu_pct") or 0.0),
            "mem_pct": float(d.get("mem_pct") or 0.0),
            "connected_clients": int(d.get("connected_clients") or 0),
            "ports_up": sum(1 for p in sw_ports if p["port_status"] == "up"),
            "ports_total": len(sw_ports),
            "anomalies": sum(1 for p in sw_ports if bool(p["anomaly_flag"])),
            "seats_count": len(sw_seats),
            "employees_count": sum(1 for s in sw_seats if s.get("emp_id")),
            "poe_watts": round(sum(float(p["poe_watts"] or 0.0) for p in sw_ports), 1),
            "active_vlans": sorted(sw_vlans),
            "hub_ports_count": hub_cnt,
            "trunk_ports_count": trunk_cnt,
            "uplink_ports_count": uplink_cnt,
            "ap_ports_count": ap_cnt,
        }
        nodes.append(node)

        if valid_parent:
            parent_ports = [p.strip() for p in str(d.get("parent_port") or "").split(",") if p.strip()]
            matched_bindings = [
                b for b in bindings_by_sw.get(valid_parent, [])
                if b["switch_port"] in parent_ports
            ]
            max_util = max((float(b.get("utilization_pct") or 0.0) for b in matched_bindings), default=0.0)
            max_loss = max((float(b.get("packet_loss_pct") or 0.0) for b in matched_bindings), default=0.0)
            total_rx = round(sum(float(b.get("rx_mbps") or 0.0) for b in matched_bindings), 1)
            total_tx = round(sum(float(b.get("tx_mbps") or 0.0) for b in matched_bindings), 1)
            link_speed = matched_bindings[0]["speed_mbps"] if matched_bindings else d.get("port_speed_spec")
            link_status = "down" if (d.get("device_status") == "down") else "up"
            link_vlans: set[int] = set()
            for mb in matched_bindings:
                link_vlans.update(_parse_vlan_list(mb.get("vlan"), mb.get("tagged_vlans")))
            if d.get("ap_vlan"):
                try:
                    link_vlans.add(int(d["ap_vlan"]))
                except (TypeError, ValueError):
                    pass

            role_cur = d["device_role"]
            p_role_dev = dev_by_id[valid_parent]["device_role"]
            if role_cur == "wireless_ap":
                ltype = "ap"
            elif role_cur == "server":
                ltype = "server"
            elif any(mb.get("port_role") == "trunk" for mb in matched_bindings) or (p_role_dev == role_cur and role_cur == "access_switch"):
                ltype = "trunk"
            else:
                ltype = "uplink"

            parent_map[sid] = valid_parent
            edge_pairs.add((valid_parent, sid))
            e_obj = {
                "source": valid_parent,
                "target": sid,
                "source_port": d.get("parent_port"),
                "target_port": d.get("uplink_port") or (matched_bindings[0].get("lldp_remote_port") if matched_bindings else None),
                "speed": link_speed,
                "status": link_status,
                "utilization_pct": max_util,
                "packet_loss_pct": max_loss,
                "rx_mbps": total_rx,
                "tx_mbps": total_tx,
                "congested": max_util >= warn_util or max_loss >= warn_loss,
                "inferred": False,
                "lldp_verified": bool(matched_bindings and matched_bindings[0].get("lldp_neighbor")),
                "link_type": ltype,
                "vlans": sorted(link_vlans),
            }
            edges.append(e_obj)
            undirected_edges[frozenset((valid_parent, sid))] = e_obj

    # 補充所有由 LLDP (SNMP / show lldp nei) 實測發現的跨交換器 / 備援 Trunk / AP 實體連線
    for b in bindings:
        sw_id = b["switch_id"]
        if sw_id not in dev_by_id or b.get("port_status") != "up":
            continue
        neigh_raw = str(b.get("lldp_neighbor") or "").split("(")[0].strip().lower()
        ip_raw = str(b.get("ip_address") or "").strip()
        peer_id = (
            dev_lookup.get(neigh_raw)
            or dev_lookup.get(neigh_raw.split(".")[0])
            or dev_lookup.get(ip_raw)
        )
        if not peer_id or peer_id == sw_id:
            continue
        pair_key = frozenset((sw_id, peer_id))
        b_vlans = _parse_vlan_list(b.get("vlan"), b.get("tagged_vlans"))
        if pair_key in undirected_edges:
            # 補齊對端埠號、VLAN 與 LLDP 驗證旗標
            ex = undirected_edges[pair_key]
            ex["lldp_verified"] = True
            if ex["source"] == sw_id and not ex.get("source_port"):
                ex["source_port"] = b["switch_port"]
            elif ex["target"] == sw_id and not ex.get("target_port"):
                ex["target_port"] = b["switch_port"]
            if b.get("lldp_remote_port"):
                if ex["source"] == sw_id and not ex.get("target_port"):
                    ex["target_port"] = b["lldp_remote_port"]
                elif ex["target"] == sw_id and not ex.get("source_port"):
                    ex["source_port"] = b["lldp_remote_port"]
            if b_vlans:
                ex["vlans"] = sorted(set(ex.get("vlans") or []) | set(b_vlans))
            continue

        # 新增額外的實體 LLDP 互連線（例如跨樓層 Trunk 或雙核心備援線）
        r_a = rank_map.get(dev_by_id[sw_id]["device_role"], 5)
        r_b = rank_map.get(dev_by_id[peer_id]["device_role"], 5)
        if r_a <= r_b:
            src, tgt = sw_id, peer_id
            s_port, t_port = b["switch_port"], b.get("lldp_remote_port")
        else:
            src, tgt = peer_id, sw_id
            s_port, t_port = b.get("lldp_remote_port"), b["switch_port"]

        tgt_role = dev_by_id[tgt]["device_role"]
        if tgt_role == "wireless_ap":
            ltype = "ap"
        elif tgt_role == "server":
            ltype = "server"
        elif r_a == r_b or b.get("port_role") == "trunk" or len(b_vlans) >= 2:
            ltype = "trunk"
        else:
            ltype = "uplink"

        u_pct = float(b.get("utilization_pct") or 0.0)
        l_pct = float(b.get("packet_loss_pct") or 0.0)
        e_obj = {
            "source": src,
            "target": tgt,
            "source_port": s_port,
            "target_port": t_port,
            "speed": b.get("speed_mbps") or "1000M",
            "status": "up",
            "utilization_pct": u_pct,
            "packet_loss_pct": l_pct,
            "rx_mbps": float(b.get("rx_mbps") or 0.0),
            "tx_mbps": float(b.get("tx_mbps") or 0.0),
            "congested": u_pct >= warn_util or l_pct >= warn_loss,
            "inferred": False,
            "lldp_verified": True,
            "link_type": ltype,
            "vlans": b_vlans,
        }
        edges.append(e_obj)
        edge_pairs.add((src, tgt))
        undirected_edges[pair_key] = e_obj
        if tgt not in parent_map:
            parent_map[tgt] = src

    # 自動為尚未指定上層亦無 LLDP 的納管設備補上邏輯階層連線，確保新增設備加入後自動串聯不孤立
    firewalls = [n for n in nodes if n["device_role"] == "firewall"]
    cores = [n for n in nodes if n["device_role"] == "core_switch"]
    accesses = [n for n in nodes if n["device_role"] == "access_switch"]
    primary_fw = firewalls[0]["id"] if firewalls else None
    primary_core = cores[0]["id"] if cores else None
    primary_acc = accesses[0]["id"] if accesses else None
    root_id = primary_fw or primary_core or primary_acc or (nodes[0]["id"] if nodes else None)

    def _creates_cycle(child: str, cand_parent: str) -> bool:
        cur: str | None = cand_parent
        seen: set[str] = {child}
        while cur:
            if cur in seen:
                return True
            seen.add(cur)
            cur = parent_map.get(cur)
        return False

    for n in nodes:
        nid = n["id"]
        if nid == root_id or nid in parent_map:
            continue
        role = n["device_role"]
        fl = n.get("floor")
        cand: str | None = None
        if role == "firewall":
            cand = primary_fw
        elif role == "core_switch":
            cand = primary_fw or (primary_core if primary_core != nid else None)
        elif role == "access_switch":
            cand = primary_core or primary_fw or (primary_acc if primary_acc != nid else None)
        elif role == "wireless_ap":
            same_fl_sw = next((a["id"] for a in accesses if fl and a.get("floor") == fl), None)
            cand = same_fl_sw or primary_acc or primary_core or primary_fw
        elif role == "server":
            same_fl_sw = next((s["id"] for s in (cores + accesses) if fl and s.get("floor") == fl), None)
            cand = same_fl_sw or primary_core or primary_acc or primary_fw
        else:
            cand = root_id

        if cand and cand != nid and frozenset((cand, nid)) not in undirected_edges and not _creates_cycle(nid, cand):
            parent_map[nid] = cand
            edge_pairs.add((cand, nid))
            n["effective_parent_id"] = cand
            edges.append(
                {
                    "source": cand,
                    "target": nid,
                    "source_port": None,
                    "target_port": None,
                    "speed": "Auto",
                    "status": "down" if n["device_status"] == "down" else "up",
                    "utilization_pct": 0.0,
                    "packet_loss_pct": 0.0,
                    "rx_mbps": 0.0,
                    "tx_mbps": 0.0,
                    "congested": False,
                    "inferred": True,
                    "lldp_verified": False,
                    "link_type": "inferred",
                    "vlans": [],
                }
            )

    rca_by_device: dict[str, Any] = {}
    for d in devs:
        try:
            rca_by_device[d["switch_id"]] = discovery_service.analyze_device_impact(d["switch_id"])
        except Exception:
            pass

    return {"nodes": nodes, "edges": edges, "all_vlans": sorted(all_vlans_set), "rca_by_device": rca_by_device}


@app.get("/api/racks")
def list_mdf_idf_racks() -> list[dict[str, Any]]:
    """回傳各區域機房機櫃配置（支援單機櫃與雙機櫃伺服器配置）。"""
    floors = db.fetch_all("SELECT * FROM floorplans")
    floors.sort(key=lambda x: FLOOR_ORDER.get(x["floor"], 99))
    devs = db.fetch_all("SELECT * FROM network_devices WHERE device_role != 'wireless_ap' ORDER BY rack_unit DESC")
    pp_counts = db.fetch_all("SELECT idf_room, COUNT(*) AS jacks FROM patch_panels GROUP BY idf_room")
    pp_map = {r["idf_room"]: int(r["jacks"]) for r in pp_counts}

    rooms: list[dict[str, Any]] = []
    for fl in floors:
        fl_devs = [d for d in devs if d.get("floor") == fl["floor"]]
        racks_grouped: dict[str, list[dict[str, Any]]] = {}
        for d in fl_devs:
            rname = d.get("rack_name") or "Rack-01 (樓層網路櫃)"
            racks_grouped.setdefault(rname, []).append(
                {
                    "switch_id": d["switch_id"],
                    "hostname": d["hostname"],
                    "mgmt_ip": str(d["mgmt_ip"]),
                    "model": d["model"],
                    "os_version": d.get("os_version"),
                    "device_role": d["device_role"],
                    "rack_unit": d.get("rack_unit") or "U10",
                    "device_status": d.get("device_status") or "up",
                    "cpu_pct": float(d.get("cpu_pct") or 0.0),
                    "mem_pct": float(d.get("mem_pct") or 0.0),
                }
            )
        rooms.append(
            {
                "floor": fl["floor"],
                "idf_room": fl["idf_room"],
                "display_name": fl["display_name"],
                "rack_count": int(fl["rack_count"]),
                "patch_jacks_count": pp_map.get(fl["idf_room"], 0),
                "racks": [{"rack_name": k, "devices": v} for k, v in sorted(racks_grouped.items())],
            }
        )
    return rooms


@app.get("/api/rca/impact/{device_id}")
def get_rca_impact(device_id: str) -> dict[str, Any]:
    """根因分析與影響評估 (RCA)：計算設備斷線將影響哪些下游交換器、AP、伺服器、座位與部門。"""
    assert discovery_service is not None
    try:
        return discovery_service.analyze_device_impact(device_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/devices/{device_id}/simulate-status")
def simulate_device_status(device_id: str, payload: DeviceStatusSimRequest) -> dict[str, Any]:
    """模擬設備斷線/恢復（用於實測根因分析、座位圖紅燈告警與拓撲連動）。"""
    dev = db.fetch_one("SELECT * FROM network_devices WHERE switch_id = ?", (device_id,))
    if not dev:
        raise HTTPException(status_code=404, detail=f"找不到設備 {device_id}")
    st = payload.status.lower()
    if st not in ("up", "down", "degraded"):
        raise HTTPException(status_code=400, detail="狀態必須為 up / down / degraded")
    db.execute("UPDATE network_devices SET device_status = ? WHERE switch_id = ?", (st, device_id))
    assert discovery_service is not None
    discovery_service.log_audit(
        "device_status_sim",
        payload.operator,
        device_id,
        f"設備 {device_id} ({dev['model']}) 狀態變更為 {st.upper()}",
        "critical" if st == "down" else "info",
    )
    impact = discovery_service.analyze_device_impact(device_id)
    return {"status": "ok", "device_id": device_id, "device_status": st, "impact": impact}


# =============================================================================
# 4. 遠端埠位控制 API (Port Enable/Disable, PoE Bounce, VLAN, Quarantine)
# =============================================================================

@app.post("/api/ports/{switch_id}/{switch_port:path}/admin-state")
def set_port_admin_state(switch_id: str, switch_port: str, payload: PortAdminStateRequest) -> dict[str, Any]:
    assert discovery_service is not None
    return discovery_service.set_port_admin_state(switch_id, switch_port, payload.enabled, payload.operator, payload.reason)


@app.post("/api/ports/{switch_id}/{switch_port:path}/poe-bounce")
def bounce_port_poe(switch_id: str, switch_port: str, payload: PoeBounceRequest) -> dict[str, Any]:
    assert discovery_service is not None
    try:
        return discovery_service.bounce_poe(switch_id, switch_port, payload.operator, payload.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/ports/{switch_id}/{switch_port:path}/vlan")
def change_port_vlan(switch_id: str, switch_port: str, payload: VlanChangeRequest) -> dict[str, Any]:
    assert discovery_service is not None
    return discovery_service.change_vlan(switch_id, switch_port, payload.vlan, payload.operator, payload.reason)


@app.post("/api/ports/{switch_id}/{switch_port:path}/quarantine")
def quarantine_port(switch_id: str, switch_port: str, payload: PortQuarantineRequest) -> dict[str, Any]:
    assert discovery_service is not None
    return discovery_service.quarantine_port(
        switch_id, switch_port, payload.quarantine, payload.mode, payload.operator, payload.reason
    )


@app.post("/api/discovery/scan")
def trigger_discovery_scan(payload: TriggerScanRequest) -> dict[str, Any]:
    assert discovery_service is not None
    return discovery_service.run_full_scan(simulate_event=payload.simulate_event, operator=payload.operator)


@app.get("/api/discovery/status")
def get_discovery_status() -> dict[str, Any]:
    """回傳目前探索模式、devices_inventory.yaml 載入狀態與 SSH/資料庫就緒診斷資訊。"""
    assert discovery_service is not None
    return discovery_service.get_discovery_status()


@app.post("/api/discovery/sync-inventory")
def sync_discovery_inventory() -> dict[str, Any]:
    """手動將 devices_inventory.yaml 同步寫入資料庫，不需重啟容器。"""
    assert discovery_service is not None
    res = discovery_service.sync_inventory_to_db(force=True)
    discovery_service.log_audit(
        "inventory_sync",
        "it-admin",
        "YAML",
        f"從 devices_inventory.yaml 同步 {res['synced_devices']} 台設備與 {res['synced_floors']} 個樓層",
        "info",
    )
    return {"status": "ok", **res}


# =============================================================================
# 5. 設備清冊、交換器面板、資安中心、流量預警與歷史稽核 API
# =============================================================================

@app.delete("/api/devices/{switch_id}")
def delete_network_device(switch_id: str) -> dict[str, Any]:
    """刪除不再使用的網路設備或範例設備（同時清除關聯埠位快取）。"""
    existing = db.fetch_one("SELECT switch_id FROM network_devices WHERE switch_id = ?", (switch_id,))
    if not existing:
        raise HTTPException(status_code=404, detail=f"找不到設備 {switch_id}")
    db.execute("DELETE FROM active_bindings WHERE switch_id = ?", (switch_id,))
    db.execute("DELETE FROM patch_panels WHERE switch_id = ?", (switch_id,))
    db.execute("DELETE FROM network_devices WHERE switch_id = ?", (switch_id,))
    assert discovery_service is not None
    discovery_service.switch_collector, discovery_service.arp_collectors = discovery_service._build_collectors()
    discovery_service.log_audit("device_delete", "it-admin", switch_id, f"刪除納管設備 {switch_id}", "warning")
    return {"status": "ok", "deleted": switch_id}


@app.post("/api/devices")
def create_network_device(payload: DeviceCreateRequest) -> dict[str, Any]:
    """透過 Web 介面或 API 新增防火牆、核心/接入交換器、伺服器或無線 AP。"""
    now = _now_iso()
    role = payload.device_role.strip().lower()
    if role not in ("firewall", "core_switch", "access_switch", "wireless_ap", "server"):
        raise HTTPException(status_code=400, detail=f"不支援的設備角色: {role}")

    fl = (payload.floor or "").strip() or None
    if fl:
        b_floor = fl.split("-")[0] if "-" in fl else fl
        u_code = f"-{fl.split('-')[1]}" if "-" in fl else "-1"
        db.execute(
            "INSERT INTO floorplans (floor, building_floor, unit_code, display_name, idf_room, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (floor) DO NOTHING",
            (fl, b_floor, u_code, f"{fl} 辦公區", payload.idf_room or f"{fl}-IDF", now),
        )

    sid = payload.switch_id.strip()
    hostname = (payload.hostname or f"{sid.lower()}.local").strip()
    snmp_ver = (payload.snmp_version or "").strip().lower() or None
    if snmp_ver == "auto":
        snmp_ver = None
    snmp_comm = (payload.snmp_community or "").strip() or None
    db.execute(
        """INSERT INTO network_devices (
            switch_id, hostname, mgmt_ip, vendor, model, port_count, uplink_count,
            poe_capable, device_role, floor, idf_room, rack_name, rack_unit,
            parent_device_id, parent_port, serial_number, purchase_date, maintenance_expiry,
            snmp_version, snmp_community, ap_vlan, ap_mac, led_mode, device_status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'normal', 'up', ?)
        ON CONFLICT (switch_id) DO UPDATE SET
            hostname = EXCLUDED.hostname,
            mgmt_ip = EXCLUDED.mgmt_ip,
            vendor = EXCLUDED.vendor,
            model = EXCLUDED.model,
            port_count = EXCLUDED.port_count,
            uplink_count = EXCLUDED.uplink_count,
            poe_capable = EXCLUDED.poe_capable,
            device_role = EXCLUDED.device_role,
            floor = COALESCE(EXCLUDED.floor, network_devices.floor),
            idf_room = COALESCE(EXCLUDED.idf_room, network_devices.idf_room),
            rack_name = COALESCE(EXCLUDED.rack_name, network_devices.rack_name),
            rack_unit = COALESCE(EXCLUDED.rack_unit, network_devices.rack_unit),
            parent_device_id = COALESCE(EXCLUDED.parent_device_id, network_devices.parent_device_id),
            parent_port = COALESCE(EXCLUDED.parent_port, network_devices.parent_port),
            serial_number = COALESCE(EXCLUDED.serial_number, network_devices.serial_number),
            purchase_date = COALESCE(EXCLUDED.purchase_date, network_devices.purchase_date),
            maintenance_expiry = COALESCE(EXCLUDED.maintenance_expiry, network_devices.maintenance_expiry),
            snmp_version = EXCLUDED.snmp_version,
            snmp_community = EXCLUDED.snmp_community,
            ap_vlan = COALESCE(EXCLUDED.ap_vlan, network_devices.ap_vlan),
            ap_mac = COALESCE(EXCLUDED.ap_mac, network_devices.ap_mac)""",
        (
            sid, hostname, payload.mgmt_ip.strip(), payload.vendor.strip(), payload.model.strip(),
            payload.port_count, payload.uplink_count,
            True if (db.is_postgres and payload.poe_capable) else (False if db.is_postgres else (1 if payload.poe_capable else 0)),
            role, fl, (payload.idf_room or "").strip() or None,
            (payload.rack_name or "Rack-01").strip(), (payload.rack_unit or "U1").strip(),
            (payload.parent_device_id or "").strip() or None, (payload.parent_port or "").strip() or None,
            (payload.serial_number or "").strip() or None, payload.purchase_date or None, payload.maintenance_expiry or None,
            snmp_ver, snmp_comm, payload.ap_vlan, (payload.ap_mac or "").strip().lower() or None,
            now,
        ),
    )
    assert discovery_service is not None
    discovery_service.switch_collector, discovery_service.arp_collectors = discovery_service._build_collectors()
    discovery_service.log_audit("device_create", "it-admin", sid, f"新增納管設備 {sid} ({role} / {payload.mgmt_ip} / SNMP:{snmp_ver or 'default'})", "info")
    row = db.fetch_one("SELECT * FROM network_devices WHERE switch_id = ?", (sid,))
    assert row is not None
    row["mgmt_ip"] = str(row["mgmt_ip"])
    return {"status": "ok", "device": row}


@app.get("/api/aps")
def list_wireless_aps(
    floor: str | None = Query(default=None),
    status: str | None = Query(default=None),
    q: str | None = Query(default=None),
) -> dict[str, Any]:
    """列出所有納管無線基地台 (Wireless AP) 監控清單，含連接交換器/埠位、IP、VLAN、PoE、LED 定位狀態與架構拓撲資料。"""
    if discovery_service is not None:
        try:
            discovery_service.sync_aps_from_switch_bindings()
        except Exception:
            pass
    all_devs = db.fetch_all("SELECT * FROM network_devices")
    dev_by_id = {d["switch_id"]: d for d in all_devs}
    aps_raw = [d for d in all_devs if d.get("device_role") == "wireless_ap"]
    aps_raw.sort(key=lambda d: (FLOOR_ORDER.get(d.get("floor") or "", 99), d.get("floor") or "", d["switch_id"]))

    items: list[dict[str, Any]] = []
    for ap in aps_raw:
        parent_id = ap.get("parent_device_id")
        parent_port = ap.get("parent_port")
        parent_dev = dev_by_id.get(parent_id) if parent_id else None
        port_row = (
            db.fetch_one(
                "SELECT * FROM active_bindings WHERE switch_id = ? AND switch_port = ?",
                (parent_id, parent_port),
            )
            if parent_id and parent_port
            else None
        )
        port_status = port_row["port_status"] if port_row else ("up" if ap.get("device_status") == "up" else "down")
        effective_status = "down" if (ap.get("device_status") == "down" or port_status in ("down", "admin-down")) else "up"
        vlan_val = (port_row.get("vlan") if port_row and port_row.get("vlan") is not None else ap.get("ap_vlan"))
        mac_val = (str(port_row["mac_address"]) if port_row and port_row.get("mac_address") else ap.get("ap_mac"))
        ip_val = str(ap["mgmt_ip"]) if ap.get("mgmt_ip") and str(ap["mgmt_ip"]) != "0.0.0.0" else (str(port_row["ip_address"]) if port_row and port_row.get("ip_address") else "0.0.0.0")

        items.append(
            {
                "ap_id": ap["switch_id"],
                "ap_name": ap["switch_id"],
                "hostname": ap.get("hostname") or ap["switch_id"],
                "mgmt_ip": ip_val,
                "mac_address": mac_val,
                "vlan": vlan_val,
                "model": ap.get("model") or "Wireless AP",
                "os_version": ap.get("os_version") or "AP OS",
                "floor": ap.get("floor") or (parent_dev.get("floor") if parent_dev else None),
                "location": ap.get("idf_room") or "—",
                "serial_number": ap.get("serial_number"),
                "device_status": effective_status,
                "led_mode": (ap.get("led_mode") or "normal").lower(),
                "connected_clients": int(ap.get("connected_clients") or 0),
                "parent_switch_id": parent_id,
                "parent_switch_ip": str(parent_dev["mgmt_ip"]) if parent_dev and parent_dev.get("mgmt_ip") else None,
                "parent_switch_model": parent_dev.get("model") if parent_dev else None,
                "parent_port": parent_port,
                "port_status": port_status,
                "speed_mbps": (port_row.get("speed_mbps") if port_row else None) or ap.get("port_speed_spec") or "1000M",
                "poe_status": (port_row.get("poe_status") if port_row else "delivering" if effective_status == "up" else "off"),
                "poe_watts": float(port_row.get("poe_watts") or 0.0) if port_row else 0.0,
                "rx_mbps": float(port_row.get("rx_mbps") or 0.0) if port_row else 0.0,
                "tx_mbps": float(port_row.get("tx_mbps") or 0.0) if port_row else 0.0,
                "last_seen": str(port_row["last_seen"]) if port_row and port_row.get("last_seen") else str(ap.get("created_at") or ""),
            }
        )

    summary = {
        "total": len(items),
        "up": sum(1 for x in items if x["device_status"] == "up"),
        "down": sum(1 for x in items if x["device_status"] != "up"),
        "led_blinking": sum(1 for x in items if x["led_mode"] == "blink"),
        "led_off": sum(1 for x in items if x["led_mode"] == "off"),
        "total_clients": sum(x["connected_clients"] for x in items),
        "total_poe_watts": round(sum(x["poe_watts"] for x in items), 1),
    }

    filtered = items
    if floor and floor != "all":
        filtered = [x for x in filtered if x.get("floor") == floor]
    if status and status != "all":
        if status == "blink":
            filtered = [x for x in filtered if x["led_mode"] == "blink"]
        elif status == "off":
            filtered = [x for x in filtered if x["led_mode"] == "off"]
        else:
            filtered = [x for x in filtered if x["device_status"] == status]
    if q:
        needle = q.strip().lower()
        filtered = [
            x for x in filtered
            if any(
                needle in str(x.get(f) or "").lower()
                for f in ("ap_id", "hostname", "mgmt_ip", "mac_address", "vlan", "model", "floor", "location", "parent_switch_id", "parent_port", "serial_number")
            )
        ]

    # 架構圖節點資料：Core -> Access Switch -> AP
    cores = [
        {"switch_id": d["switch_id"], "mgmt_ip": str(d["mgmt_ip"]), "model": d["model"], "floor": d.get("floor"), "device_status": d["device_status"]}
        for d in all_devs if d.get("device_role") == "core_switch"
    ]
    switches = [
        {
            "switch_id": d["switch_id"],
            "mgmt_ip": str(d["mgmt_ip"]),
            "model": d["model"],
            "floor": d.get("floor"),
            "parent_device_id": d.get("parent_device_id"),
            "parent_port": d.get("parent_port"),
            "device_status": d["device_status"],
            "ap_count": sum(1 for a in items if a["parent_switch_id"] == d["switch_id"]),
        }
        for d in all_devs if d.get("device_role") == "access_switch"
    ]
    return {
        "summary": summary,
        "items": filtered,
        "cores": cores,
        "switches": switches,
        "ap_ssh_configured": bool(settings.ap_ssh_username.strip() and settings.ap_ssh_password),
    }


@app.post("/api/aps/sync-from-switches")
def sync_aps_from_switches() -> dict[str, Any]:
    """立即從交換器既有埠位（LLDP/PoE/AP 標記）同步所有無線 AP 至監控清單。"""
    assert discovery_service is not None
    synced = discovery_service.sync_aps_from_switch_bindings()
    linked = discovery_service.sync_switch_parents_from_lldp()
    return {
        "status": "ok",
        "synced_aps": synced,
        "linked_switches": linked,
        "message": f"已從交換器埠位同步 {synced} 顆無線 AP，並更新 {linked} 條 LLDP 上下游連線",
    }


@app.post("/api/aps/{ap_id}/led")
def control_ap_led(ap_id: str, payload: ApLedControlRequest) -> dict[str, Any]:
    """獨立 SSH 登入單台無線 AP 控制 LED 燈（blink 閃爍定位 / normal 正常亮燈 / off 關燈模式）。"""
    assert discovery_service is not None
    try:
        return discovery_service.set_ap_led_mode(
            ap_id,
            payload.mode,
            payload.operator,
            host=payload.host,
            port=payload.port,
            username=payload.username,
            password=payload.password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/aps/{ap_id}/ssh-exec")
def exec_ap_ssh(ap_id: str, payload: ApSshExecRequest) -> dict[str, Any]:
    """獨立 SSH 登入單台無線 AP 執行自訂 CLI 指令並即時回傳終端輸出。"""
    assert discovery_service is not None
    try:
        return discovery_service.exec_ap_ssh_commands(
            ap_id,
            payload.commands,
            payload.operator,
            host=payload.host,
            port=payload.port,
            username=payload.username,
            password=payload.password,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/aps/client-trace/commands")
def preview_wireless_trace_commands(
    mac: str = Query(..., description="終端 MAC Address 或 IPv4 位址"),
    cli_profile: str = Query(default="instant", description="instant | controller"),
    focus: str = Query(default="all", description="all | roaming | signal | disconnect"),
) -> dict[str, Any]:
    """依 MAC 或 IP 與架構模式自動產生完整無線診斷 CLI 指令清單（可供預覽或一鍵複製）。"""
    assert wireless_diag_service is not None
    try:
        q_type, mac_colon, query_ip = parse_client_query(mac)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if q_type == "ip" and query_ip:
        mac_colon = wireless_diag_service._resolve_mac_from_db_by_ip(query_ip)
    return {
        "query_input": mac.strip(),
        "query_type": q_type,
        "resolved_from_ip": query_ip,
        "mac_address": mac_colon,
        "cli_profile": cli_profile,
        "focus": focus,
        "commands": build_diagnostic_commands(mac_colon, cli_profile=cli_profile, focus=focus, ip_address=query_ip),
    }


@app.post("/api/aps/client-trace")
def trace_wireless_client_by_mac(payload: WirelessClientTraceRequest) -> dict[str, Any]:
    """輸入終端 MAC Address 或 IP 位址，一鍵自動查詢 AP 連線、訊號品質、跨 AP 漫遊切換與斷線原因。"""
    assert wireless_diag_service is not None
    target_val = (payload.query or payload.mac_address or "").strip()
    if not target_val:
        raise HTTPException(status_code=400, detail="請輸入欲查詢的終端 MAC Address 或 IPv4 位址")
    try:
        return wireless_diag_service.trace_client_by_mac(
            mac_address=target_val,
            scope=payload.scope,
            floor=payload.floor,
            ap_id=payload.ap_id,
            controller_host=payload.controller_host,
            cli_profile=payload.cli_profile,
            focus=payload.focus,
            port=payload.port,
            username=payload.username,
            password=payload.password,
            operator=payload.operator,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/export/aps-csv")
def export_aps_csv() -> StreamingResponse:
    data = list_wireless_aps(floor=None, status=None, q=None)
    headers = [
        "ap_id", "hostname", "device_status", "mgmt_ip", "mac_address", "vlan", "model", "floor", "location",
        "parent_switch_id", "parent_port", "port_status", "speed_mbps", "poe_status", "poe_watts",
        "connected_clients", "led_mode", "serial_number", "last_seen",
    ]
    return _csv_response(data["items"], headers, "netseat_wireless_aps.csv")


@app.get("/api/devices")
def list_network_devices() -> list[dict[str, Any]]:
    role_order = {"firewall": 0, "core_switch": 1, "access_switch": 2, "wireless_ap": 3, "server": 4}
    devices = db.fetch_all("SELECT * FROM network_devices")
    devices.sort(key=lambda d: (role_order.get(d["device_role"], 9), FLOOR_ORDER.get(d.get("floor") or "", 99), d["switch_id"]))
    for dev in devices:
        dev["poe_capable"] = bool(dev.get("poe_capable"))
        dev["cpu_pct"] = float(dev.get("cpu_pct") or 0.0)
        dev["mem_pct"] = float(dev.get("mem_pct") or 0.0)
        dev["mgmt_ip"] = str(dev["mgmt_ip"])
        ports = db.fetch_all(
            "SELECT port_status, anomaly_flag, poe_watts, port_role, utilization_pct FROM active_bindings WHERE switch_id = ?",
            (dev["switch_id"],),
        )
        dev["stats"] = {
            "total_ports": len(ports),
            "ports_up": sum(1 for p in ports if p["port_status"] == "up"),
            "ports_down": sum(1 for p in ports if p["port_status"] != "up"),
            "ports_anomaly": sum(1 for p in ports if bool(p["anomaly_flag"])),
            "poe_watts_total": round(sum(float(p["poe_watts"] or 0.0) for p in ports), 1),
            "max_util_pct": round(max((float(p["utilization_pct"] or 0.0) for p in ports), default=0.0), 1),
        }
    return devices


@app.get("/api/devices/all/ports")
def list_all_device_ports() -> dict[str, Any]:
    """一次回傳所有納管交換器之完整實體埠矩陣。"""
    switches = db.fetch_all(
        "SELECT switch_id FROM network_devices WHERE device_role IN ('core_switch', 'access_switch') ORDER BY switch_id"
    )
    return {s["switch_id"]: list_device_ports(s["switch_id"]) for s in switches}


@app.get("/api/devices/{switch_id}/ports")
def list_device_ports(switch_id: str) -> dict[str, Any]:
    dev = db.fetch_one("SELECT * FROM network_devices WHERE switch_id = ?", (switch_id,))
    if not dev:
        raise HTTPException(status_code=404, detail=f"找不到網路設備 {switch_id}")
    dev["poe_capable"] = bool(dev.get("poe_capable"))
    dev["mgmt_ip"] = str(dev["mgmt_ip"])

    rows = db.fetch_all(
        """
        SELECT
            ab.*,
            p.jack_id,
            p.patch_panel_pos,
            s.seat_id,
            s.floor,
            e.name AS emp_name,
            e.ext_number,
            e.dept
        FROM active_bindings ab
        LEFT JOIN patch_panels p ON p.switch_id = ab.switch_id AND p.switch_port = ab.switch_port
        LEFT JOIN seats s ON s.jack_id = p.jack_id
        LEFT JOIN employees e ON e.seat_id = s.seat_id
        WHERE ab.switch_id = ?
        """,
        (switch_id,),
    )
    ports = []
    for r in rows:
        item = dict(r)
        item["anomaly_flag"] = bool(item["anomaly_flag"])
        item["quarantined"] = bool(item.get("quarantined"))
        item["mac_count"] = int(item.get("mac_count") or (1 if item.get("mac_address") else 0))
        item["vlans_list"] = _parse_vlan_list(item.get("vlan"), item.get("tagged_vlans"))
        for nk in ("poe_watts", "rx_mbps", "tx_mbps", "utilization_pct", "packet_loss_pct"):
            item[nk] = float(item.get(nk) or 0.0)
        for k in ("mac_address", "ip_address", "last_seen"):
            if item.get(k) is not None:
                item[k] = str(item[k])
        item["port_num"] = _port_sort_key(item["switch_port"])[-1]
        ports.append(item)
    ports.sort(key=lambda x: _port_sort_key(x["switch_port"]))
    return {"device": dev, "ports": ports}


@app.get("/api/security/rogues")
def list_rogue_devices() -> list[dict[str, Any]]:
    """列出所有非法接入 / 未授權 MAC / 隔離中埠位。"""
    rows = db.fetch_all(
        SEAT_TOPOLOGY_SQL + " WHERE ab.anomaly_flag = ? OR ab.quarantined = ? ORDER BY s.floor, s.seat_id",
        (True if db.is_postgres else 1, True if db.is_postgres else 1),
    )
    return [_normalize_row(r) for r in rows]


@app.get("/api/monitoring/traffic")
def get_traffic_monitoring() -> dict[str, Any]:
    """回傳 Zabbix 整合的鏈路流量與瓶頸預警清單（上行鏈路 + 高負載/高封包遺失埠位）。"""
    warn_pct = float(db.get_setting("traffic_warn_pct", "75"))
    loss_warn = float(db.get_setting("packet_loss_warn_pct", "0.5"))
    rows = db.fetch_all(
        """
        SELECT ab.switch_id, ab.switch_port, ab.port_role, ab.port_description, ab.speed_mbps,
               ab.port_status, ab.rx_mbps, ab.tx_mbps, ab.utilization_pct, ab.packet_loss_pct,
               ab.crc_errors, ab.lldp_neighbor, nd.floor, nd.idf_room
        FROM active_bindings ab
        JOIN network_devices nd ON nd.switch_id = ab.switch_id
        WHERE ab.port_status = 'up' AND (ab.port_role IN ('uplink', 'trunk', 'server', 'ap') OR ab.utilization_pct >= ? OR ab.packet_loss_pct >= ?)
        ORDER BY ab.utilization_pct DESC, ab.packet_loss_pct DESC
        """,
        (warn_pct, loss_warn),
    )
    items = []
    for r in rows:
        it = dict(r)
        for nk in ("rx_mbps", "tx_mbps", "utilization_pct", "packet_loss_pct"):
            it[nk] = float(it.get(nk) or 0.0)
        it["severity"] = (
            "critical"
            if it["utilization_pct"] >= 90 or it["packet_loss_pct"] >= 1.0
            else ("warning" if it["utilization_pct"] >= warn_pct or it["packet_loss_pct"] >= loss_warn else "normal")
        )
        items.append(it)
    return {
        "thresholds": {"traffic_warn_pct": warn_pct, "packet_loss_warn_pct": loss_warn},
        "bottleneck_count": sum(1 for x in items if x["severity"] != "normal"),
        "links": items,
    }


@app.post("/api/integrations/zabbix/sync")
def sync_zabbix() -> dict[str, Any]:
    assert discovery_service is not None
    now = _now_iso()
    res = discovery_service.zabbix.sync_into_database(db, now)
    discovery_service.log_audit("nms_sync", "it-admin", "SRV-NMS-01", res["message"], "warning" if res.get("bottleneck_count") else "info")
    return res


@app.post("/api/integrations/graylog/test")
def test_graylog_gelf() -> dict[str, Any]:
    res = send_gelf_log(
        event_type="gelf_test",
        operator="it-admin",
        target_ref="SRV-LOG-01",
        detail="NetSeat Map GELF 1.1 測試事件：驗證資安告警與埠位異動日誌轉發",
        severity="info",
        extra={"facility": "netseat-map"},
    )
    return res


@app.get("/api/settings")
def get_system_settings() -> dict[str, Any]:
    return {
        "auto_block_rogue": db.get_setting("auto_block_rogue", "false").lower() == "true",
        "quarantine_vlan": int(db.get_setting("quarantine_vlan", "999") or "999"),
        "traffic_warn_pct": float(db.get_setting("traffic_warn_pct", "75")),
        "packet_loss_warn_pct": float(db.get_setting("packet_loss_warn_pct", "0.5")),
        "contract_warn_days": int(db.get_setting("contract_warn_days", "60") or "60"),
        "graylog_enabled": db.get_setting("graylog_enabled", "true").lower() == "true",
        "zabbix_enabled": db.get_setting("zabbix_enabled", "true").lower() == "true",
    }


@app.patch("/api/settings")
def update_system_settings(payload: SystemSettingsUpdateRequest) -> dict[str, Any]:
    now = _now_iso()
    data = payload.model_dump(exclude_none=True)
    for k, v in data.items():
        val_str = "true" if v is True else ("false" if v is False else str(v))
        db.set_setting(k, val_str, now)
    assert discovery_service is not None
    discovery_service.log_audit("settings_update", "it-admin", "SYSTEM", f"更新系統策略設定：{data}", "info")
    return get_system_settings()


# =============================================================================
# 6. 伺服器/網路設備資產與維護合約 + Client 端硬體與硬碟健康度 API
# =============================================================================

def _enrich_infra_contract(dev: dict[str, Any], warn_days: int) -> dict[str, Any]:
    out = dict(dev)
    out["mgmt_ip"] = str(out["mgmt_ip"])
    for dk in ("purchase_date", "warranty_expiry", "maintenance_expiry"):
        if out.get(dk) is not None:
            out[dk] = str(out[dk])[:10]
    exp_str = out.get("maintenance_expiry")
    if exp_str:
        try:
            exp_d = date.fromisoformat(exp_str)
            days_left = (exp_d - date.today()).days
            out["days_until_expiry"] = days_left
            if days_left < 0:
                out["maintenance_status"] = "expired"
            elif days_left <= warn_days:
                out["maintenance_status"] = "expiring_soon"
            else:
                out["maintenance_status"] = "active"
        except ValueError:
            out["days_until_expiry"] = None
            out["maintenance_status"] = "unset"
    else:
        out["days_until_expiry"] = None
        out["maintenance_status"] = "unset"
    return out


@app.get("/api/assets/infra")
def list_infra_assets(
    role: str | None = Query(default=None),
    contract_status: str | None = Query(default=None),
) -> dict[str, Any]:
    """列出所有伺服器與網路設備之序號、購買日期、保固與維護合約到期狀態。"""
    warn_days = int(db.get_setting("contract_warn_days", "60") or "60")
    role_order = {"firewall": 0, "core_switch": 1, "access_switch": 2, "server": 3, "wireless_ap": 4}
    rows = db.fetch_all("SELECT * FROM network_devices")
    items = [_enrich_infra_contract(r, warn_days) for r in rows]
    items.sort(key=lambda d: (
        0 if d["maintenance_status"] == "expired" else (1 if d["maintenance_status"] == "expiring_soon" else 2),
        role_order.get(d["device_role"], 9),
        d["switch_id"],
    ))
    summary = {
        "total": len(items),
        "expired": sum(1 for x in items if x["maintenance_status"] == "expired"),
        "expiring_soon": sum(1 for x in items if x["maintenance_status"] == "expiring_soon"),
        "active": sum(1 for x in items if x["maintenance_status"] == "active"),
        "warn_days": warn_days,
    }
    filtered = items
    if role and role != "all":
        filtered = [x for x in filtered if x["device_role"] == role]
    if contract_status and contract_status != "all":
        filtered = [x for x in filtered if x["maintenance_status"] == contract_status]
    return {"summary": summary, "items": filtered}


@app.patch("/api/assets/infra/{switch_id}")
def update_infra_asset(switch_id: str, payload: InfraAssetUpdateRequest) -> dict[str, Any]:
    existing = db.fetch_one("SELECT * FROM network_devices WHERE switch_id = ?", (switch_id,))
    if not existing:
        raise HTTPException(status_code=404, detail=f"找不到設備 {switch_id}")
    data = payload.model_dump(exclude_unset=True)
    if "snmp_version" in data:
        v = (data["snmp_version"] or "").strip().lower()
        data["snmp_version"] = None if v in ("", "auto", "default") else v
    if "snmp_community" in data:
        c = (data["snmp_community"] or "").strip()
        data["snmp_community"] = c or None
    if data:
        sets = ", ".join(f"{k} = ?" for k in data.keys())
        db.execute(f"UPDATE network_devices SET {sets} WHERE switch_id = ?", (*data.values(), switch_id))
        assert discovery_service is not None
        if "snmp_version" in data or "snmp_community" in data:
            discovery_service.switch_collector, discovery_service.arp_collectors = discovery_service._build_collectors()
        safe_log = {k: ("***" if k == "snmp_community" and v else v) for k, v in data.items()}
        discovery_service.log_audit(
            "asset_update",
            "it-admin",
            switch_id,
            f"更新設備 {switch_id} 資產/合約/SNMP設定：{safe_log}",
            "info",
        )
    warn_days = int(db.get_setting("contract_warn_days", "60") or "60")
    updated = db.fetch_one("SELECT * FROM network_devices WHERE switch_id = ?", (switch_id,))
    assert updated is not None
    return _enrich_infra_contract(updated, warn_days)


@app.post("/api/assets/contracts/notify")
def notify_expiring_contracts() -> dict[str, Any]:
    """針對已過期及即將到期維護合約發送通知至 Webhook 與 Graylog GELF。"""
    data = list_infra_assets(role=None, contract_status=None)
    alerts = [x for x in data["items"] if x["maintenance_status"] in ("expired", "expiring_soon")]
    assert discovery_service is not None
    lines = [
        f"{a['switch_id']} ({a['model']} / S/N:{a.get('serial_number') or '—'}) 到期日 {a.get('maintenance_expiry')} ({a['days_until_expiry']}天)"
        for a in alerts
    ]
    msg = f"維護合約到期通知：共 {len(alerts)} 台設備需續約 — " + ("；".join(lines) if lines else "目前無即將到期合約")
    discovery_service.log_audit("contract_alert", "it-admin", "CONTRACTS", msg, "warning" if alerts else "info")
    if alerts:
        send_alert_webhook(
            title=f"設備維護合約到期提醒 ({len(alerts)} 台)",
            message=msg,
            severity="warning",
            extra={"alerts_count": len(alerts), "devices": [a["switch_id"] for a in alerts]},
        )
    return {"status": "ok", "notified_count": len(alerts), "message": msg, "alerts": alerts}


@app.get("/api/clients")
def list_client_assets(
    health: str | None = Query(default=None, description="healthy | warning | critical | alerts"),
    floor: str | None = Query(default=None),
    q: str | None = Query(default=None),
) -> dict[str, Any]:
    """列出所有 Client 端電腦硬體規格（CPU/RAM/HDD/型號/序號）與硬碟 S.M.A.R.T. 健康度。"""
    rows = db.fetch_all("SELECT * FROM client_assets ORDER BY CASE disk_health_status WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, asset_id")
    items = []
    for r in rows:
        it = dict(r)
        for k in ("purchase_date", "warranty_expiry", "last_reported_at"):
            if it.get(k) is not None:
                it[k] = str(it[k])
        items.append(it)

    summary = {
        "total": len(items),
        "healthy": sum(1 for x in items if x["disk_health_status"] == "healthy"),
        "warning": sum(1 for x in items if x["disk_health_status"] == "warning"),
        "critical": sum(1 for x in items if x["disk_health_status"] == "critical"),
    }
    filtered = items
    if health == "alerts":
        filtered = [x for x in filtered if x["disk_health_status"] in ("warning", "critical")]
    elif health and health != "all":
        filtered = [x for x in filtered if x["disk_health_status"] == health]
    if floor and floor != "all":
        filtered = [x for x in filtered if x.get("floor") == floor]
    if q:
        needle = q.strip().lower()
        filtered = [
            x for x in filtered
            if any(
                needle in str(x.get(f) or "").lower()
                for f in ("asset_id", "hostname", "seat_id", "emp_name", "dept", "model", "serial_number", "cpu_model", "disk_model", "ip_address", "mac_address")
            )
        ]
    return {"summary": summary, "items": filtered}


@app.post("/api/clients/report")
def report_client_inventory(payload: ClientReportRequest) -> dict[str, Any]:
    """接收 Windows AD GPO PowerShell 腳本或 Zabbix Agent 2 回報之 Client 硬體與硬碟健康度。"""
    now = _now_iso()
    mac_norm = payload.mac_address.lower().strip().replace("-", ":") if payload.mac_address else None
    seat_id = payload.seat_id
    floor = None
    emp_name = None
    dept = None

    # 依 MAC 或座位自動反查對應座位與員工
    if not seat_id and mac_norm:
        seat_row = db.fetch_one(
            """SELECT s.seat_id, s.floor, e.name AS emp_name, e.dept
               FROM seats s LEFT JOIN employees e ON e.seat_id = s.seat_id
               WHERE LOWER(CAST(s.expected_mac AS TEXT)) = ?""",
            (mac_norm,),
        )
        if seat_row:
            seat_id, floor, emp_name, dept = seat_row["seat_id"], seat_row["floor"], seat_row["emp_name"], seat_row["dept"]
    elif seat_id:
        seat_row = db.fetch_one(
            "SELECT s.floor, e.name AS emp_name, e.dept FROM seats s LEFT JOIN employees e ON e.seat_id = s.seat_id WHERE s.seat_id = ?",
            (seat_id,),
        )
        if seat_row:
            floor, emp_name, dept = seat_row["floor"], seat_row["emp_name"], seat_row["dept"]

    asset_id = payload.asset_id or (f"PC-{seat_id}" if seat_id else payload.hostname)
    health_st = payload.disk_health_status.lower()
    if health_st not in ("healthy", "warning", "critical", "unknown"):
        health_st = "unknown"

    db.execute(
        """INSERT INTO client_assets (
            asset_id, hostname, seat_id, floor, emp_name, dept, mac_address, ip_address,
            manufacturer, model, serial_number, asset_tag, os_name, cpu_model, cpu_cores, ram_gb,
            storage_summary, disk_model, disk_type, disk_health_status, disk_health_pct, disk_temp_c,
            disk_bad_sectors, disk_power_on_hours, disk_detail, purchase_date, warranty_expiry,
            report_source, last_reported_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT (asset_id) DO UPDATE SET
            hostname = EXCLUDED.hostname,
            seat_id = COALESCE(EXCLUDED.seat_id, client_assets.seat_id),
            floor = COALESCE(EXCLUDED.floor, client_assets.floor),
            emp_name = COALESCE(EXCLUDED.emp_name, client_assets.emp_name),
            dept = COALESCE(EXCLUDED.dept, client_assets.dept),
            mac_address = COALESCE(EXCLUDED.mac_address, client_assets.mac_address),
            ip_address = COALESCE(EXCLUDED.ip_address, client_assets.ip_address),
            manufacturer = COALESCE(EXCLUDED.manufacturer, client_assets.manufacturer),
            model = COALESCE(EXCLUDED.model, client_assets.model),
            serial_number = COALESCE(EXCLUDED.serial_number, client_assets.serial_number),
            asset_tag = COALESCE(EXCLUDED.asset_tag, client_assets.asset_tag),
            os_name = COALESCE(EXCLUDED.os_name, client_assets.os_name),
            cpu_model = COALESCE(EXCLUDED.cpu_model, client_assets.cpu_model),
            cpu_cores = COALESCE(EXCLUDED.cpu_cores, client_assets.cpu_cores),
            ram_gb = COALESCE(EXCLUDED.ram_gb, client_assets.ram_gb),
            storage_summary = COALESCE(EXCLUDED.storage_summary, client_assets.storage_summary),
            disk_model = COALESCE(EXCLUDED.disk_model, client_assets.disk_model),
            disk_type = COALESCE(EXCLUDED.disk_type, client_assets.disk_type),
            disk_health_status = EXCLUDED.disk_health_status,
            disk_health_pct = EXCLUDED.disk_health_pct,
            disk_temp_c = COALESCE(EXCLUDED.disk_temp_c, client_assets.disk_temp_c),
            disk_bad_sectors = EXCLUDED.disk_bad_sectors,
            disk_power_on_hours = EXCLUDED.disk_power_on_hours,
            disk_detail = COALESCE(EXCLUDED.disk_detail, client_assets.disk_detail),
            purchase_date = COALESCE(EXCLUDED.purchase_date, client_assets.purchase_date),
            warranty_expiry = COALESCE(EXCLUDED.warranty_expiry, client_assets.warranty_expiry),
            report_source = EXCLUDED.report_source,
            last_reported_at = EXCLUDED.last_reported_at""",
        (
            asset_id, payload.hostname, seat_id, floor, emp_name, dept, mac_norm, payload.ip_address,
            payload.manufacturer, payload.model, payload.serial_number, payload.asset_tag, payload.os_name,
            payload.cpu_model, payload.cpu_cores, payload.ram_gb, payload.storage_summary, payload.disk_model,
            payload.disk_type, health_st, payload.disk_health_pct, payload.disk_temp_c,
            payload.disk_bad_sectors, payload.disk_power_on_hours, payload.disk_detail,
            payload.purchase_date, payload.warranty_expiry, payload.report_source, now,
        ),
    )

    if health_st in ("warning", "critical"):
        assert discovery_service is not None
        detail = f"Client 硬碟健康度告警：{payload.hostname} ({seat_id or '未綁定座位'}) 狀態 {health_st.upper()} ({payload.disk_health_pct}% / 錯誤 {payload.disk_bad_sectors}) — {payload.disk_detail or ''}"
        discovery_service.log_audit("disk_health_alert", payload.report_source, asset_id, detail, "critical" if health_st == "critical" else "warning")
        send_alert_webhook(title=f"Client 硬碟健康度異常 ({payload.hostname})", message=detail, severity=health_st)

    row = db.fetch_one("SELECT * FROM client_assets WHERE asset_id = ?", (asset_id,))
    return {"status": "ok", "asset": row}


@app.get("/api/history")
def list_device_history(
    event_type: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
) -> list[dict[str, Any]]:
    rows = db.fetch_all("SELECT * FROM device_history ORDER BY history_id DESC LIMIT ?", (limit,))
    if event_type and event_type != "all":
        rows = [r for r in rows if r["event_type"] == event_type]
    if q:
        needle = q.strip().lower()
        rows = [
            r for r in rows
            if any(needle in str(r.get(k) or "").lower() for k in ("seat_id", "switch_id", "switch_port", "mac_address", "ip_address", "detail"))
        ]
    return rows


@app.get("/api/audit-logs")
def list_audit_logs(limit: int = Query(default=50, ge=1, le=300)) -> list[dict[str, Any]]:
    rows = db.fetch_all("SELECT * FROM audit_logs ORDER BY log_id DESC LIMIT ?", (limit,))
    for r in rows:
        r["graylog_sent"] = bool(r.get("graylog_sent"))
    return rows


# =============================================================================
# 7. CSV 報表匯出與批次匯入 API
# =============================================================================

def _csv_response(rows: list[dict[str, Any]], headers: list[str], filename: str) -> StreamingResponse:
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.DictWriter(buf, fieldnames=headers, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.get("/api/export/audit-csv")
def export_audit_csv() -> StreamingResponse:
    rows = [_normalize_row(r) for r in db.fetch_all(SEAT_TOPOLOGY_SQL + " ORDER BY s.floor, s.seat_id")]
    headers = [
        "floor", "seat_id", "zone", "seat_type", "emp_id", "emp_name", "dept", "title", "ext_number", "ad_account",
        "jack_id", "idf_room", "patch_panel_pos", "switch_id", "switch_port", "admin_status", "port_status",
        "vlan", "ip_address", "mac_address", "expected_mac", "rx_mbps", "tx_mbps", "utilization_pct",
        "lldp_device_type", "poe_status", "poe_watts", "quarantined", "anomaly_flag", "anomaly_reason", "last_seen",
    ]
    return _csv_response(rows, headers, "netseat_topology_audit.csv")


@app.get("/api/export/infra-assets-csv")
def export_infra_assets_csv() -> StreamingResponse:
    data = list_infra_assets(role=None, contract_status=None)
    headers = [
        "switch_id", "device_role", "floor", "idf_room", "rack_name", "rack_unit", "vendor", "model",
        "mgmt_ip", "serial_number", "asset_tag", "purchase_date", "warranty_expiry",
        "maintenance_vendor", "maintenance_contract_no", "maintenance_expiry", "days_until_expiry", "maintenance_status",
    ]
    return _csv_response(data["items"], headers, "netseat_infra_assets_contracts.csv")


@app.get("/api/export/clients-csv")
def export_clients_csv() -> StreamingResponse:
    data = list_client_assets(health=None, floor=None, q=None)
    headers = [
        "asset_id", "hostname", "floor", "seat_id", "emp_name", "dept", "ip_address", "mac_address",
        "manufacturer", "model", "serial_number", "asset_tag", "os_name", "cpu_model", "cpu_cores", "ram_gb",
        "storage_summary", "disk_model", "disk_type", "disk_health_status", "disk_health_pct", "disk_temp_c",
        "disk_bad_sectors", "disk_power_on_hours", "disk_detail", "purchase_date", "warranty_expiry", "report_source", "last_reported_at",
    ]
    return _csv_response(data["items"], headers, "netseat_client_hardware_disk_health.csv")


@app.get("/api/export/history-csv")
def export_history_csv() -> StreamingResponse:
    rows = db.fetch_all("SELECT * FROM device_history ORDER BY history_id DESC LIMIT 1000")
    headers = ["history_id", "created_at", "event_type", "seat_id", "switch_id", "switch_port", "mac_address", "ip_address", "old_value", "new_value", "detail"]
    return _csv_response(rows, headers, "netseat_device_history.csv")


@app.get("/api/export/logs-csv")
def export_logs_csv() -> StreamingResponse:
    rows = db.fetch_all("SELECT * FROM audit_logs ORDER BY log_id DESC LIMIT 1000")
    headers = ["log_id", "created_at", "event_type", "severity", "operator", "target_ref", "graylog_sent", "detail"]
    return _csv_response(rows, headers, "netseat_audit_logs.csv")


@app.post("/api/import/csv")
async def import_csv_inventory(file: UploadFile = File(...)) -> dict[str, Any]:
    content = (await file.read()).decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(content))
    imported = 0
    now = _now_iso()
    for row in reader:
        seat_id = (row.get("seat_id") or "").strip()
        if not seat_id:
            continue
        floor = (row.get("floor") or "Area-A").strip()
        b_floor = floor.split("-")[0] if "-" in floor else floor
        u_code = f"-{floor.split('-')[1]}" if "-" in floor else "-1"
        db.execute(
            "INSERT INTO floorplans (floor, building_floor, unit_code, display_name, updated_at) "
            "VALUES (?, ?, ?, ?, ?) ON CONFLICT (floor) DO NOTHING",
            (floor, b_floor, u_code, f"{floor} 辦公區", now),
        )
        jack_id = (row.get("jack_id") or "").strip() or None
        switch_id = (row.get("switch_id") or "").strip()
        switch_port = (row.get("switch_port") or "").strip()
        if jack_id and switch_id and switch_port:
            db.execute(
                """INSERT INTO network_devices (switch_id, hostname, mgmt_ip, vendor, model, floor)
                   VALUES (?, ?, '10.0.254.99', 'Managed Switch', 'Access Switch', ?)
                   ON CONFLICT (switch_id) DO NOTHING""",
                (switch_id, f"{switch_id.lower()}.example.local", floor),
            )
            db.execute(
                """INSERT INTO patch_panels (jack_id, idf_room, patch_panel_pos, switch_id, switch_port)
                   VALUES (?, ?, ?, ?, ?) ON CONFLICT (jack_id) DO UPDATE SET
                   idf_room = EXCLUDED.idf_room, patch_panel_pos = EXCLUDED.patch_panel_pos,
                   switch_id = EXCLUDED.switch_id, switch_port = EXCLUDED.switch_port""",
                (
                    jack_id,
                    (row.get("idf_room") or f"{floor}-IDF").strip(),
                    (row.get("patch_panel_pos") or "").strip() or None,
                    switch_id,
                    switch_port,
                ),
            )
        db.execute(
            """INSERT INTO seats (seat_id, floor, zone, pos_x, pos_y, jack_id, expected_mac, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (seat_id) DO UPDATE SET
               floor = EXCLUDED.floor, zone = EXCLUDED.zone, pos_x = EXCLUDED.pos_x,
               pos_y = EXCLUDED.pos_y, jack_id = EXCLUDED.jack_id, expected_mac = EXCLUDED.expected_mac,
               updated_at = EXCLUDED.updated_at""",
            (
                seat_id,
                floor,
                (row.get("zone") or "辦公區").strip(),
                float(row.get("pos_x") or 50.0),
                float(row.get("pos_y") or 50.0),
                jack_id,
                (row.get("expected_mac") or "").strip() or None,
                now,
            ),
        )
        emp_id = (row.get("emp_id") or "").strip()
        name = (row.get("name") or "").strip()
        if emp_id and name:
            db.execute(
                """INSERT INTO employees (emp_id, name, dept, title, ext_number, seat_id, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (emp_id) DO UPDATE SET
                   name = EXCLUDED.name, dept = EXCLUDED.dept, title = EXCLUDED.title,
                   ext_number = EXCLUDED.ext_number, seat_id = EXCLUDED.seat_id, updated_at = EXCLUDED.updated_at""",
                (
                    emp_id,
                    name,
                    (row.get("dept") or "未分類").strip(),
                    (row.get("title") or "").strip(),
                    (row.get("ext_number") or "").strip() or None,
                    seat_id,
                    now,
                ),
            )
        imported += 1

    assert discovery_service is not None
    discovery_service.log_audit("csv_import", "it-admin", file.filename or "upload.csv", f"批次匯入 {imported} 筆座位/人員對應紀錄", "info")
    return {"status": "ok", "imported_rows": imported}


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    if (STATIC_DIR / "css").exists():
        app.mount("/css", StaticFiles(directory=str(STATIC_DIR / "css")), name="css")
    if (STATIC_DIR / "js").exists():
        app.mount("/js", StaticFiles(directory=str(STATIC_DIR / "js")), name="js")


@app.get("/")
def serve_index():
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        return {"message": "NetSeat Map API is running. Place frontend at backend/static/index.html."}
    return FileResponse(str(index_path))
