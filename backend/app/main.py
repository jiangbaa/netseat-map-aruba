"""NetSeat Map FastAPI 主程式：提供座位拓撲 API、模擬/正式探索引擎、CSV 匯出與前端託管。"""

from __future__ import annotations

import asyncio
import csv
import io
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .config import settings
from .database import db
from .models import (
    PoeBounceRequest,
    SeatCreateRequest,
    SeatUpdateRequest,
    TriggerScanRequest,
    VlanChangeRequest,
)
from .services.discovery_service import DiscoveryService

STATIC_DIR = Path(__file__).resolve().parents[1] / "static"

SEAT_TOPOLOGY_SQL = """
SELECT
    s.seat_id,
    s.floor,
    s.zone,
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
    p.idf_room,
    p.patch_panel_pos,
    p.switch_id,
    p.switch_port,
    nd.hostname AS switch_hostname,
    nd.mgmt_ip AS switch_mgmt_ip,
    nd.vendor AS switch_vendor,
    nd.model AS switch_model,
    ab.mac_address,
    ab.ip_address,
    ab.vlan,
    COALESCE(ab.port_status, 'unpatched') AS port_status,
    ab.speed_mbps,
    ab.lldp_device_type,
    ab.lldp_neighbor,
    ab.poe_status,
    ab.poe_watts,
    ab.anomaly_flag AS anomaly_flag,
    ab.anomaly_reason,
    ab.last_seen
FROM seats s
LEFT JOIN employees e ON e.seat_id = s.seat_id
LEFT JOIN patch_panels p ON p.jack_id = s.jack_id
LEFT JOIN network_devices nd ON nd.switch_id = p.switch_id
LEFT JOIN active_bindings ab ON ab.switch_id = p.switch_id AND ab.switch_port = p.switch_port
"""

discovery_service: DiscoveryService | None = None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalize_row(row: dict[str, Any]) -> dict[str, Any]:
    """統一 PostgreSQL 與 SQLite 回傳的欄位型別（bool / str / float）。"""
    out = dict(row)
    out["anomaly_flag"] = bool(out.get("anomaly_flag"))
    if out.get("pos_x") is not None:
        out["pos_x"] = float(out["pos_x"])
    if out.get("pos_y") is not None:
        out["pos_y"] = float(out["pos_y"])
    if out.get("poe_watts") is not None:
        out["poe_watts"] = float(out["poe_watts"])
    for key in ("mac_address", "expected_mac", "ip_address", "switch_mgmt_ip", "last_seen"):
        if out.get(key) is not None:
            out[key] = str(out[key])
    # 計算燈號狀態：anomaly(黃) / normal(綠) / down(紅) / vacant(灰)
    if out["anomaly_flag"]:
        out["health_status"] = "anomaly"
    elif out.get("port_status") == "up":
        out["health_status"] = "normal"
    elif out.get("emp_id") or out.get("jack_id"):
        out["health_status"] = "down" if out.get("emp_id") else "vacant"
    else:
        out["health_status"] = "vacant"
    return out


async def _background_scanner_loop() -> None:
    """背景定時探索任務（正式環境每 5~10 分鐘執行，Mock 模式可隨時手動觸發）。"""
    while True:
        await asyncio.sleep(max(60, settings.scan_interval_seconds))
        if discovery_service is not None:
            try:
                discovery_service.run_full_scan(simulate_event=False, operator="scheduler")
            except Exception:
                pass


@asynccontextmanager
async def lifespan(_: FastAPI):
    global discovery_service
    db.init_mock_sqlite_if_empty()
    discovery_service = DiscoveryService(db)
    task = asyncio.create_task(_background_scanner_loop())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(
    title="NetSeat Map — 企業互動式座位圖與實體網路拓撲系統",
    version="1.0.0-template",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health_check() -> dict[str, Any]:
    return {
        "status": "ok",
        "discovery_mode": settings.discovery_mode,
        "database_engine": "postgresql" if db.is_postgres else "sqlite-mock",
        "scan_interval_seconds": settings.scan_interval_seconds,
    }


@app.get("/api/floors")
def list_floors() -> list[dict[str, Any]]:
    floors = db.fetch_all("SELECT floor, display_name, image_url, width_px, height_px FROM floorplans ORDER BY floor")
    for fl in floors:
        seats = [_normalize_row(r) for r in db.fetch_all(SEAT_TOPOLOGY_SQL + " WHERE s.floor = ?", (fl["floor"],))]
        fl["stats"] = {
            "total": len(seats),
            "normal": sum(1 for s in seats if s["health_status"] == "normal"),
            "anomaly": sum(1 for s in seats if s["health_status"] == "anomaly"),
            "down": sum(1 for s in seats if s["health_status"] == "down"),
            "vacant": sum(1 for s in seats if s["health_status"] == "vacant"),
        }
    return floors


@app.get("/api/seats")
def list_seats(
    floor: str | None = Query(default=None),
    q: str | None = Query(default=None, description="支援姓名/分機/座位/資訊座/IP/MAC/Switch Port 反查"),
    status: str | None = Query(default=None, description="normal / anomaly / down / vacant"),
) -> list[dict[str, Any]]:
    if floor:
        rows = db.fetch_all(SEAT_TOPOLOGY_SQL + " WHERE s.floor = ? ORDER BY s.seat_id", (floor,))
    else:
        rows = db.fetch_all(SEAT_TOPOLOGY_SQL + " ORDER BY s.floor, s.seat_id")

    items = [_normalize_row(r) for r in rows]

    if status and status != "all":
        items = [it for it in items if it["health_status"] == status]

    if q:
        needle = q.strip().lower()
        searchable_fields = (
            "seat_id",
            "zone",
            "emp_id",
            "emp_name",
            "dept",
            "ext_number",
            "jack_id",
            "switch_id",
            "switch_port",
            "mac_address",
            "expected_mac",
            "ip_address",
            "lldp_neighbor",
        )
        items = [
            it
            for it in items
            if any(needle in str(it.get(f) or "").lower() for f in searchable_fields)
        ]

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
    db.execute(
        "INSERT INTO seats (seat_id, floor, zone, pos_x, pos_y, jack_id, expected_mac, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (payload.seat_id, payload.floor, payload.zone, payload.pos_x, payload.pos_y, payload.jack_id, payload.expected_mac, now),
    )
    db.execute(
        "INSERT INTO audit_logs (event_type, operator, target_ref, detail, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        ("seat_create", "it-admin", payload.seat_id, f"於 {payload.floor} ({payload.pos_x:.1f}%, {payload.pos_y:.1f}%) 新增座位節點", "info", now),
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
    new_jack = payload.jack_id if payload.jack_id is not None else existing["jack_id"]
    new_expected_mac = payload.expected_mac if payload.expected_mac is not None else existing["expected_mac"]

    db.execute(
        "UPDATE seats SET pos_x = ?, pos_y = ?, zone = ?, jack_id = ?, expected_mac = ?, updated_at = ? WHERE seat_id = ?",
        (new_x, new_y, new_zone, new_jack or None, new_expected_mac or None, now, seat_id),
    )

    if payload.emp_name is not None:
        current_emp = db.fetch_one("SELECT emp_id FROM employees WHERE seat_id = ?", (seat_id,))
        if payload.emp_name.strip() == "":
            if current_emp:
                db.execute("UPDATE employees SET seat_id = NULL, updated_at = ? WHERE emp_id = ?", (now, current_emp["emp_id"]))
        elif current_emp:
            db.execute(
                "UPDATE employees SET name = ?, dept = COALESCE(?, dept), ext_number = COALESCE(?, ext_number), updated_at = ? WHERE emp_id = ?",
                (payload.emp_name.strip(), payload.dept, payload.ext_number, now, current_emp["emp_id"]),
            )
        else:
            emp_id = payload.emp_id or f"E{int(datetime.now().timestamp()) % 9000 + 1000}"
            db.execute(
                "INSERT INTO employees (emp_id, name, dept, title, ext_number, seat_id, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (emp_id, payload.emp_name.strip(), payload.dept or "未指定部門", payload.title or "同仁", payload.ext_number, seat_id, now),
            )

    db.execute(
        "INSERT INTO audit_logs (event_type, operator, target_ref, detail, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        ("seat_move", "it-admin", seat_id, f"更新座位 {seat_id} 座標 ({float(new_x):.1f}%, {float(new_y):.1f}%) / 綁定資訊", "info", now),
    )
    return get_seat(seat_id)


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


@app.post("/api/discovery/scan")
def trigger_discovery_scan(payload: TriggerScanRequest) -> dict[str, Any]:
    assert discovery_service is not None
    return discovery_service.run_full_scan(simulate_event=payload.simulate_event, operator=payload.operator)


def _port_sort_key(port_name: str) -> tuple[int, ...]:
    nums = [int(x) for x in port_name.replace("Gi", "").split("/") if x.isdigit()]
    return tuple(nums) if nums else (9999,)


@app.get("/api/devices")
def list_network_devices() -> list[dict[str, Any]]:
    devices = db.fetch_all("SELECT * FROM network_devices ORDER BY CASE WHEN device_role = 'core_switch' THEN 0 ELSE 1 END, switch_id")
    for dev in devices:
        dev["poe_capable"] = bool(dev.get("poe_capable"))
        ports = db.fetch_all(
            "SELECT port_status, anomaly_flag, poe_watts, port_role FROM active_bindings WHERE switch_id = ?",
            (dev["switch_id"],),
        )
        dev["stats"] = {
            "total_ports": len(ports),
            "ports_up": sum(1 for p in ports if p["port_status"] == "up"),
            "ports_down": sum(1 for p in ports if p["port_status"] != "up"),
            "ports_anomaly": sum(1 for p in ports if bool(p["anomaly_flag"])),
            "poe_watts_total": round(sum(float(p["poe_watts"] or 0.0) for p in ports), 1),
        }
    return devices


@app.get("/api/devices/{switch_id}/ports")
def list_device_ports(switch_id: str) -> dict[str, Any]:
    """回傳單台交換器（如 Aruba 6100 48P 或 Aruba 8100 24P 10G）所有實體埠與座位綁定狀態。"""
    dev = db.fetch_one("SELECT * FROM network_devices WHERE switch_id = ?", (switch_id,))
    if not dev:
        raise HTTPException(status_code=404, detail=f"找不到網路設備 {switch_id}")
    dev["poe_capable"] = bool(dev.get("poe_capable"))

    rows = db.fetch_all(
        """
        SELECT
            ab.switch_id,
            ab.switch_port,
            ab.port_role,
            ab.port_description,
            ab.mac_address,
            ab.ip_address,
            ab.vlan,
            ab.port_status,
            ab.speed_mbps,
            ab.lldp_device_type,
            ab.lldp_neighbor,
            ab.poe_status,
            ab.poe_watts,
            ab.anomaly_flag AS anomaly_flag,
            ab.anomaly_reason,
            ab.last_seen,
            p.jack_id,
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
        item["poe_watts"] = float(item["poe_watts"] or 0.0)
        for k in ("mac_address", "ip_address", "last_seen"):
            if item.get(k) is not None:
                item[k] = str(item[k])
        item["port_num"] = _port_sort_key(item["switch_port"])[-1]
        ports.append(item)
    ports.sort(key=lambda x: _port_sort_key(x["switch_port"]))
    return {"device": dev, "ports": ports}


@app.get("/api/audit-logs")
def list_audit_logs(limit: int = Query(default=30, ge=1, le=200)) -> list[dict[str, Any]]:
    return db.fetch_all("SELECT * FROM audit_logs ORDER BY log_id DESC LIMIT ?", (limit,))


@app.get("/api/export/audit-csv")
def export_audit_csv() -> StreamingResponse:
    """匯出全樓層「座位—人員—資訊座—Switch Port—IP/MAC」稽核報表 (UTF-8 BOM 支援 Excel 直接開啟)。"""
    rows = [_normalize_row(r) for r in db.fetch_all(SEAT_TOPOLOGY_SQL + " ORDER BY s.floor, s.seat_id")]
    buf = io.StringIO()
    buf.write("\ufeff")
    headers = [
        "floor", "seat_id", "zone", "emp_id", "emp_name", "dept", "ext_number",
        "jack_id", "idf_room", "switch_id", "switch_port", "port_status",
        "vlan", "ip_address", "mac_address", "expected_mac", "lldp_device_type",
        "poe_status", "anomaly_flag", "anomaly_reason", "last_seen",
    ]
    writer = csv.DictWriter(buf, fieldnames=headers, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=netseat_topology_audit.csv"},
    )


@app.post("/api/import/csv")
async def import_csv_inventory(file: UploadFile = File(...)) -> dict[str, Any]:
    """從 Excel 另存的 CSV 批次匯入「座位—人員—資訊座—Switch Port」基礎對應表。"""
    content = (await file.read()).decode("utf-8-sig")
    reader = csv.DictReader(io.StringIO(content))
    imported = 0
    now = _now_iso()
    for row in reader:
        seat_id = (row.get("seat_id") or "").strip()
        if not seat_id:
            continue
        floor = (row.get("floor") or "5F").strip()
        db.execute(
            "INSERT INTO floorplans (floor, display_name, updated_at) VALUES (?, ?, ?) ON CONFLICT (floor) DO NOTHING",
            (floor, f"{floor} 辦公區", now),
        )
        jack_id = (row.get("jack_id") or "").strip() or None
        switch_id = (row.get("switch_id") or "").strip()
        switch_port = (row.get("switch_port") or "").strip()
        if jack_id and switch_id and switch_port:
            db.execute(
                """INSERT INTO network_devices (switch_id, hostname, mgmt_ip, vendor, model)
                   VALUES (?, ?, '10.10.254.99', 'Unknown', 'Imported')
                   ON CONFLICT (switch_id) DO NOTHING""",
                (switch_id, f"{switch_id.lower()}.corp.local"),
            )
            db.execute(
                """INSERT INTO patch_panels (jack_id, idf_room, switch_id, switch_port)
                   VALUES (?, ?, ?, ?) ON CONFLICT (jack_id) DO UPDATE SET
                   idf_room = EXCLUDED.idf_room, switch_id = EXCLUDED.switch_id, switch_port = EXCLUDED.switch_port""",
                (jack_id, (row.get("idf_room") or f"{floor}-IDF").strip(), switch_id, switch_port),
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

    db.execute(
        "INSERT INTO audit_logs (event_type, operator, target_ref, detail, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        ("csv_import", "it-admin", file.filename or "upload.csv", f"批次匯入 {imported} 筆座位/人員對應紀錄", "info", now),
    )
    return {"status": "ok", "imported_rows": imported}


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
def serve_index():
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        return {"message": "NetSeat Map API is running. Place frontend at backend/static/index.html."}
    return FileResponse(str(index_path))
