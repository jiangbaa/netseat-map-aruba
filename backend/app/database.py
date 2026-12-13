"""資料庫抽象層：支援正式環境 PostgreSQL，並內建免安裝 SQLite Mock 資料庫。

已內建 Aruba CX 8100 (24P 10G Core) 與兩台 Aruba CX 6100 (48P PoE+ Access) 完整實體埠矩陣。
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import settings


SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS floorplans (
    floor TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    image_url TEXT,
    width_px INTEGER DEFAULT 1200,
    height_px INTEGER DEFAULT 720,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS network_devices (
    switch_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL UNIQUE,
    mgmt_ip TEXT NOT NULL,
    vendor TEXT NOT NULL,
    model TEXT NOT NULL,
    port_count INTEGER NOT NULL DEFAULT 48,
    uplink_count INTEGER NOT NULL DEFAULT 4,
    port_speed_spec TEXT DEFAULT '1G PoE+',
    poe_capable INTEGER DEFAULT 1,
    device_role TEXT DEFAULT 'access_switch',
    idf_room TEXT,
    snmp_enabled INTEGER DEFAULT 1,
    ssh_enabled INTEGER DEFAULT 1,
    rest_api_enabled INTEGER DEFAULT 1,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS patch_panels (
    jack_id TEXT PRIMARY KEY,
    idf_room TEXT NOT NULL,
    patch_panel_pos TEXT,
    switch_id TEXT NOT NULL REFERENCES network_devices(switch_id),
    switch_port TEXT NOT NULL,
    notes TEXT,
    UNIQUE(switch_id, switch_port)
);

CREATE TABLE IF NOT EXISTS seats (
    seat_id TEXT PRIMARY KEY,
    floor TEXT NOT NULL REFERENCES floorplans(floor),
    zone TEXT,
    pos_x REAL NOT NULL,
    pos_y REAL NOT NULL,
    jack_id TEXT UNIQUE REFERENCES patch_panels(jack_id),
    expected_mac TEXT,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS employees (
    emp_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    dept TEXT NOT NULL,
    title TEXT,
    ext_number TEXT UNIQUE,
    email TEXT,
    seat_id TEXT UNIQUE REFERENCES seats(seat_id),
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS active_bindings (
    switch_id TEXT NOT NULL REFERENCES network_devices(switch_id),
    switch_port TEXT NOT NULL,
    port_role TEXT DEFAULT 'access',
    port_description TEXT,
    mac_address TEXT,
    ip_address TEXT,
    vlan INTEGER,
    port_status TEXT NOT NULL DEFAULT 'down',
    speed_mbps TEXT,
    lldp_device_type TEXT,
    lldp_neighbor TEXT,
    poe_status TEXT DEFAULT 'off',
    poe_watts REAL DEFAULT 0.0,
    anomaly_flag INTEGER DEFAULT 0,
    anomaly_reason TEXT,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (switch_id, switch_port)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    operator TEXT DEFAULT 'system',
    target_ref TEXT,
    detail TEXT NOT NULL,
    severity TEXT DEFAULT 'info',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Database:
    """輕量級資料庫封裝，同時支援 SQLite (本地模板) 與 PostgreSQL (Docker / 正式機)。"""

    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self.is_postgres = database_url.startswith("postgresql://") or database_url.startswith("postgres://")
        self.sqlite_path: str | None = None
        if not self.is_postgres:
            raw = database_url.replace("sqlite:///", "", 1)
            self.sqlite_path = raw if raw == ":memory:" else str(Path(raw).resolve())

    def _convert_sql(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.is_postgres else sql

    @contextmanager
    def connection(self) -> Iterator[Any]:
        if self.is_postgres:
            import psycopg
            from psycopg.rows import dict_row

            conn = psycopg.connect(self.database_url, row_factory=dict_row)
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        else:
            assert self.sqlite_path is not None
            conn = sqlite3.connect(self.sqlite_path)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def fetch_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        query = self._convert_sql(sql)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(query, params)
            return [dict(r) for r in cur.fetchall()]

    def fetch_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        query = self._convert_sql(sql)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(query, params)
            row = cur.fetchone()
            return dict(row) if row else None

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        query = self._convert_sql(sql)
        with self.connection() as conn:
            cur = conn.cursor()
            cur.execute(query, params)

    def init_mock_sqlite_if_empty(self) -> None:
        """本地 SQLite 模式下自動建立資料表並載入 Aruba 6100 (48P) / 8100 (24P 10G) 完整範例資料。"""
        if self.is_postgres:
            return
        with self.connection() as conn:
            conn.executescript(SQLITE_SCHEMA)
            count = conn.execute("SELECT COUNT(*) FROM network_devices").fetchone()[0]
            if count > 0:
                return
            now = _now_iso()

            conn.executemany(
                "INSERT INTO floorplans (floor, display_name, image_url, width_px, height_px, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    ("5F", "5F 研發與系統維運區 (Aruba 6100-48P)", None, 1200, 720, now),
                    ("6F", "6F 業務與行政管理區 (Aruba 6100-48P)", None, 1200, 720, now),
                ],
            )

            conn.executemany(
                """INSERT INTO network_devices (
                    switch_id, hostname, mgmt_ip, vendor, model,
                    port_count, uplink_count, port_speed_spec, poe_capable, device_role, idf_room
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                [
                    ("CORE-8100-01", "core-8100-01.corp.local", "10.10.254.1", "Aruba AOS-CX", "Aruba CX 8100 24x10G SFP+ 4x40/100G (R9W94A)", 24, 4, "10G SFP+", 0, "core_switch", "B1-MDF-Core"),
                    ("SW-5F-6100-01", "sw-5f-6100-01.corp.local", "10.10.254.11", "Aruba AOS-CX", "Aruba CX 6100 48G Class4 PoE 4SFP+ (JL675A)", 48, 4, "1G PoE+", 1, "access_switch", "5F-IDF-North"),
                    ("SW-6F-6100-01", "sw-6f-6100-01.corp.local", "10.10.254.21", "Aruba AOS-CX", "Aruba CX 6100 48G Class4 PoE 4SFP+ (JL675A)", 48, 4, "1G PoE+", 1, "access_switch", "6F-IDF-East"),
                ],
            )

            conn.executemany(
                "INSERT INTO patch_panels (jack_id, idf_room, patch_panel_pos, switch_id, switch_port, notes) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    ("5F-A01", "5F-IDF-North", "PP1-P01", "SW-5F-6100-01", "1/1/1", "5F 研發A區 第1排"),
                    ("5F-A02", "5F-IDF-North", "PP1-P02", "SW-5F-6100-01", "1/1/2", "5F 研發A區 第1排"),
                    ("5F-A03", "5F-IDF-North", "PP1-P03", "SW-5F-6100-01", "1/1/3", "5F 研發A區 第1排"),
                    ("5F-A04", "5F-IDF-North", "PP1-P04", "SW-5F-6100-01", "1/1/4", "5F 研發A區 第1排"),
                    ("5F-A05", "5F-IDF-North", "PP1-P05", "SW-5F-6100-01", "1/1/5", "5F 研發A區 第2排"),
                    ("5F-A06", "5F-IDF-North", "PP1-P06", "SW-5F-6100-01", "1/1/6", "5F 研發A區 第2排"),
                    ("5F-A07", "5F-IDF-North", "PP1-P07", "SW-5F-6100-01", "1/1/7", "5F 研發A區 第2排"),
                    ("5F-A08", "5F-IDF-North", "PP1-P08", "SW-5F-6100-01", "1/1/8", "5F 研發A區 第2排"),
                    ("5F-B01", "5F-IDF-North", "PP2-P01", "SW-5F-6100-01", "1/1/25", "5F 維運區主管位"),
                    ("5F-B02", "5F-IDF-North", "PP2-P02", "SW-5F-6100-01", "1/1/26", "5F 維運區網管席"),
                    ("5F-B03", "5F-IDF-North", "PP2-P03", "SW-5F-6100-01", "1/1/27", "5F 維運區資安席"),
                    ("5F-B04", "5F-IDF-North", "PP2-P04", "SW-5F-6100-01", "1/1/28", "5F 維運區備用位"),
                    ("5F-B05", "5F-IDF-North", "PP2-P05", "SW-5F-6100-01", "1/1/29", "5F 維運區值班席"),
                    ("5F-B06", "5F-IDF-North", "PP2-P06", "SW-5F-6100-01", "1/1/30", "5F 維運區監控席"),
                    ("5F-M01", "5F-IDF-North", "PP2-P20", "SW-5F-6100-01", "1/1/44", "玉山會議室桌面資訊座"),
                    ("5F-P01", "5F-IDF-North", "PP2-P24", "SW-5F-6100-01", "1/1/48", "5F 影印事務機專線"),
                    ("6F-A01", "6F-IDF-East", "PP1-P01", "SW-6F-6100-01", "1/1/1", "6F 業務A區"),
                    ("6F-A02", "6F-IDF-East", "PP1-P02", "SW-6F-6100-01", "1/1/2", "6F 業務A區"),
                    ("6F-A03", "6F-IDF-East", "PP1-P03", "SW-6F-6100-01", "1/1/3", "6F 業務A區"),
                    ("6F-A04", "6F-IDF-East", "PP1-P04", "SW-6F-6100-01", "1/1/4", "6F 業務A區"),
                    ("6F-B01", "6F-IDF-East", "PP1-P17", "SW-6F-6100-01", "1/1/17", "6F 人資行政區"),
                    ("6F-B02", "6F-IDF-East", "PP1-P18", "SW-6F-6100-01", "1/1/18", "6F 人資行政區"),
                    ("6F-B03", "6F-IDF-East", "PP1-P19", "SW-6F-6100-01", "1/1/19", "6F 財務會計區"),
                    ("6F-B04", "6F-IDF-East", "PP1-P20", "SW-6F-6100-01", "1/1/20", "6F 財務會計區"),
                ],
            )

            conn.executemany(
                "INSERT INTO seats (seat_id, floor, zone, pos_x, pos_y, jack_id, expected_mac, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    ("5F-S01", "5F", "研發 A 區", 14.0, 22.0, "5F-A01", "00:1b:44:11:3a:b1", now),
                    ("5F-S02", "5F", "研發 A 區", 24.5, 22.0, "5F-A02", "00:1b:44:11:3a:b2", now),
                    ("5F-S03", "5F", "研發 A 區", 35.0, 22.0, "5F-A03", "00:1b:44:11:3a:b3", now),
                    ("5F-S04", "5F", "研發 A 區", 45.5, 22.0, "5F-A04", "00:1b:44:11:3a:b4", now),
                    ("5F-S05", "5F", "研發 A 區", 14.0, 39.0, "5F-A05", "00:1b:44:11:3a:b5", now),
                    ("5F-S06", "5F", "研發 A 區", 24.5, 39.0, "5F-A06", "00:1b:44:11:3a:b6", now),
                    ("5F-S07", "5F", "研發 A 區", 35.0, 39.0, "5F-A07", "00:1b:44:11:3a:b7", now),
                    ("5F-S08", "5F", "研發 A 區", 45.5, 39.0, "5F-A08", None, now),
                    ("5F-S09", "5F", "系統維運 B 區", 14.0, 68.0, "5F-B01", "00:1b:44:22:4c:01", now),
                    ("5F-S10", "5F", "系統維運 B 區", 25.0, 68.0, "5F-B02", "00:1b:44:22:4c:02", now),
                    ("5F-S11", "5F", "系統維運 B 區", 36.0, 68.0, "5F-B03", "00:1b:44:22:4c:03", now),
                    ("5F-S12", "5F", "系統維運 B 區", 14.0, 84.0, "5F-B04", None, now),
                    ("5F-S13", "5F", "系統維運 B 區", 25.0, 84.0, "5F-B05", "00:1b:44:22:4c:05", now),
                    ("5F-S14", "5F", "系統維運 B 區", 36.0, 84.0, "5F-B06", "00:1b:44:22:4c:06", now),
                    ("5F-M01", "5F", "玉山會議室", 72.0, 28.0, "5F-M01", "00:1b:44:99:01:01", now),
                    ("5F-P01", "5F", "公共事務區", 63.0, 76.0, "5F-P01", "a4:5d:36:cc:88:01", now),
                    ("6F-S01", "6F", "業務拓展區", 16.0, 26.0, "6F-A01", "00:1b:44:66:1a:01", now),
                    ("6F-S02", "6F", "業務拓展區", 28.0, 26.0, "6F-A02", "00:1b:44:66:1a:02", now),
                    ("6F-S03", "6F", "業務拓展區", 40.0, 26.0, "6F-A03", "00:1b:44:66:1a:03", now),
                    ("6F-S04", "6F", "業務拓展區", 52.0, 26.0, "6F-A04", "00:1b:44:66:1a:04", now),
                    ("6F-S05", "6F", "人資行政區", 16.0, 68.0, "6F-B01", "00:1b:44:66:2b:01", now),
                    ("6F-S06", "6F", "人資行政區", 28.0, 68.0, "6F-B02", "00:1b:44:66:2b:02", now),
                    ("6F-S07", "6F", "財務會計區", 45.0, 68.0, "6F-B03", "00:1b:44:66:3c:01", now),
                    ("6F-S08", "6F", "財務會計區", 57.0, 68.0, "6F-B04", "00:1b:44:66:3c:02", now),
                ],
            )

            conn.executemany(
                "INSERT INTO employees (emp_id, name, dept, title, ext_number, email, seat_id, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    ("E1001", "林志明", "研發一部", "資深後端工程師", "5101", "zm.lin@corp.local", "5F-S01", now),
                    ("E1002", "陳怡君", "研發一部", "前端架構師", "5102", "yj.chen@corp.local", "5F-S02", now),
                    ("E1003", "王柏翰", "研發一部", "全端工程師", "5103", "bh.wang@corp.local", "5F-S03", now),
                    ("E1004", "張雅婷", "研發一部", "QA 測試組長", "5104", "yt.chang@corp.local", "5F-S04", now),
                    ("E1005", "黃冠宇", "研發二部", "DevOps 工程師", "5105", "gy.huang@corp.local", "5F-S05", now),
                    ("E1006", "李佳穎", "研發二部", "資料工程師", "5106", "jy.li@corp.local", "5F-S06", now),
                    ("E1007", "吳宗憲", "研發二部", "雲端架構師", "5107", "zx.wu@corp.local", "5F-S07", now),
                    ("E2001", "蔡明達", "資訊維運部", "IT 維運經理", "5201", "md.tsai@corp.local", "5F-S09", now),
                    ("E2002", "鄭宇軒", "資訊維運部", "資深網管工程師", "5202", "yx.cheng@corp.local", "5F-S10", now),
                    ("E2003", "許書豪", "資訊維運部", "資安工程師", "5203", "sh.hsu@corp.local", "5F-S11", now),
                    ("E2005", "劉佩珊", "資訊維運部", "系統工程師", "5205", "ps.liu@corp.local", "5F-S13", now),
                    ("E2006", "周建宏", "資訊維運部", "Helpdesk 專員", "5206", "jh.chou@corp.local", "5F-S14", now),
                    ("E3001", "楊淑芬", "企業業務部", "業務協理", "6101", "sf.yang@corp.local", "6F-S01", now),
                    ("E3002", "郭俊宏", "企業業務部", "資深客戶經理", "6102", "jh.kuo@corp.local", "6F-S02", now),
                    ("E3003", "洪詩涵", "企業業務部", "專案業務", "6103", "sh.hung@corp.local", "6F-S03", now),
                    ("E3004", "謝承恩", "企業業務部", "售前顧問", "6104", "ce.hsieh@corp.local", "6F-S04", now),
                    ("E4001", "邱婉婷", "人資行政部", "人資主任", "6201", "wt.chiu@corp.local", "6F-S05", now),
                    ("E4002", "曾彥廷", "人資行政部", "總務專員", "6202", "yt.tseng@corp.local", "6F-S06", now),
                    ("E5001", "賴美玲", "財務會計部", "財務經理", "6301", "ml.lai@corp.local", "6F-S07", now),
                    ("E5002", "徐家豪", "財務會計部", "資深會計師", "6302", "jh.hsu@corp.local", "6F-S08", now),
                ],
            )

            # 1. 建立完整實體埠骨架：兩台 Aruba 6100 (各 48P + 4 SFP+) 與一台 Aruba 8100 (24P 10G + 4 QSFP28)
            skeleton_rows: list[tuple[Any, ...]] = []
            for sw_id, lag_label in (("SW-5F-6100-01", "LAG1"), ("SW-6F-6100-01", "LAG2")):
                for p in range(1, 53):
                    is_uplink = p > 48
                    desc = (
                        f"Uplink -> CORE-8100-01 ({lag_label})"
                        if p in (49, 50)
                        else ("10G SFP+ Spare" if is_uplink else "Unused Access Port")
                    )
                    skeleton_rows.append(
                        (
                            sw_id,
                            f"1/1/{p}",
                            "uplink" if is_uplink else "access",
                            desc,
                            None,
                            None,
                            1 if is_uplink else 99,
                            "up" if p in (49, 50) else "down",
                            "10G" if p in (49, 50) else "auto",
                            "Core Switch" if p in (49, 50) else None,
                            "core-8100-01.corp.local" if p in (49, 50) else None,
                            "off",
                            0.0,
                            0,
                            None,
                            now,
                        )
                    )

            for p in range(1, 29):
                is_qsfp = p > 24
                skeleton_rows.append(
                    (
                        "CORE-8100-01",
                        f"1/1/{p}",
                        "uplink" if is_qsfp else "trunk",
                        "QSFP28 40/100G Core Reserved" if is_qsfp else "10G SFP+ Available",
                        None,
                        None,
                        1,
                        "down",
                        "auto",
                        None,
                        None,
                        "n/a",
                        0.0,
                        0,
                        None,
                        now,
                    )
                )

            conn.executemany(
                """INSERT INTO active_bindings (
                    switch_id, switch_port, port_role, port_description, mac_address, ip_address, vlan,
                    port_status, speed_mbps, lldp_device_type, lldp_neighbor, poe_status, poe_watts,
                    anomaly_flag, anomaly_reason, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                skeleton_rows,
            )

            # 2. 寫入啟用中的核心 10G 埠與樓層存取埠即時連線狀態
            populated = [
                # Aruba CX 8100 (24x 10G SFP+)
                ("CORE-8100-01", "1/1/1", "trunk", "LAG1 -> SW-5F-6100-01 (1/1/49)", "90:20:c2:61:00:11", "10.10.254.11", 1, "up", "10G", "Access Switch", "sw-5f-6100-01.corp.local", "n/a", 0.0, 0, None, now),
                ("CORE-8100-01", "1/1/2", "trunk", "LAG1 -> SW-5F-6100-01 (1/1/50)", "90:20:c2:61:00:12", "10.10.254.11", 1, "up", "10G", "Access Switch", "sw-5f-6100-01.corp.local", "n/a", 0.0, 0, None, now),
                ("CORE-8100-01", "1/1/3", "trunk", "LAG2 -> SW-6F-6100-01 (1/1/49)", "90:20:c2:61:00:21", "10.10.254.21", 1, "up", "10G", "Access Switch", "sw-6f-6100-01.corp.local", "n/a", 0.0, 0, None, now),
                ("CORE-8100-01", "1/1/4", "trunk", "LAG2 -> SW-6F-6100-01 (1/1/50)", "90:20:c2:61:00:22", "10.10.254.21", 1, "up", "10G", "Access Switch", "sw-6f-6100-01.corp.local", "n/a", 0.0, 0, None, now),
                ("CORE-8100-01", "1/1/5", "uplink", "Firewall Primary -> FW-HQ-01", "d4:f4:be:aa:01:01", "10.10.254.254", 1, "up", "10G", "Firewall", "fw-pa-hq-01.corp.local", "n/a", 0.0, 0, None, now),
                ("CORE-8100-01", "1/1/9", "server", "VMware ESXi Host-01 (10G)", "3c:ec:ef:10:01:01", "10.10.100.11", 100, "up", "10G", "Server", "esxi-node-01.corp.local", "n/a", 0.0, 0, None, now),
                ("CORE-8100-01", "1/1/10", "server", "VMware ESXi Host-02 (10G)", "3c:ec:ef:10:01:02", "10.10.100.12", 100, "up", "10G", "Server", "esxi-node-02.corp.local", "n/a", 0.0, 0, None, now),
                ("CORE-8100-01", "1/1/11", "server", "AD / Windows DHCP Server", "3c:ec:ef:10:01:10", "10.10.1.10", 100, "up", "10G", "Server", "dc-dhcp-01.corp.local", "n/a", 0.0, 0, None, now),
                ("CORE-8100-01", "1/1/12", "server", "Core NAS Storage (10G)", "00:11:32:aa:99:12", "10.10.100.20", 100, "up", "10G", "Storage", "nas-core-01.corp.local", "n/a", 0.0, 0, None, now),
                # SW-5F-6100-01 (48P PoE+)
                ("SW-5F-6100-01", "1/1/1", "access", "5F-A01 / 5F-S01", "00:1b:44:11:3a:b1", "10.10.30.101", 30, "up", "1000M", "IP Phone + PC", "Yealink-T46U (Ext 5101)", "delivering", 5.4, 0, None, now),
                ("SW-5F-6100-01", "1/1/2", "access", "5F-A02 / 5F-S02", "00:1b:44:11:3a:b2", "10.10.30.102", 30, "up", "1000M", "IP Phone + PC", "Yealink-T46U (Ext 5102)", "delivering", 5.1, 0, None, now),
                ("SW-5F-6100-01", "1/1/3", "access", "5F-A03 / 5F-S03", "de:ad:be:ef:99:13", "10.10.30.199", 30, "up", "1000M", "Unknown", "Personal-MacBook-Pro", "off", 0.0, 1, "MAC 與資產登錄 (00:1b:44:11:3a:b3) 不符，疑似私接筆電", now),
                ("SW-5F-6100-01", "1/1/4", "access", "5F-A04 / 5F-S04", "00:1b:44:11:3a:b4", "10.10.30.104", 30, "up", "1000M", "IP Phone + PC", "Yealink-T46U (Ext 5104)", "delivering", 4.9, 0, None, now),
                ("SW-5F-6100-01", "1/1/5", "access", "5F-A05 / 5F-S05", "00:1b:44:11:3a:b5", "10.10.30.105", 30, "up", "1000M", "PC", "WORKSTATION-RD05", "off", 0.0, 0, None, now),
                ("SW-5F-6100-01", "1/1/6", "access", "5F-A06 / 5F-S06", None, None, 30, "down", "auto", None, None, "searching", 0.0, 0, "Port Link Down（同仁外出或網路線鬆脫）", now),
                ("SW-5F-6100-01", "1/1/7", "access", "5F-A07 / 5F-S07", "00:1b:44:11:3a:b7", "10.10.30.107", 30, "up", "1000M", "IP Phone + PC", "Yealink-T46U (Ext 5107)", "delivering", 5.6, 0, None, now),
                ("SW-5F-6100-01", "1/1/8", "access", "5F-A08 / 5F-S08", None, None, 99, "down", "auto", None, None, "off", 0.0, 0, None, now),
                ("SW-5F-6100-01", "1/1/25", "access", "5F-B01 / 5F-S09", "00:1b:44:22:4c:01", "10.10.10.201", 10, "up", "1000M", "IP Phone + PC", "Cisco-CP-8841 (Ext 5201)", "delivering", 6.8, 0, None, now),
                ("SW-5F-6100-01", "1/1/26", "access", "5F-B02 / 5F-S10", "00:1b:44:22:4c:02", "10.10.10.202", 10, "up", "1000M", "IP Phone + PC", "Cisco-CP-8841 (Ext 5202)", "delivering", 6.5, 0, None, now),
                ("SW-5F-6100-01", "1/1/27", "access", "5F-B03 / 5F-S11", "00:1b:44:22:4c:03", "10.10.10.203", 10, "up", "1000M", "PC", "SEC-WORKSTATION-01", "off", 0.0, 0, None, now),
                ("SW-5F-6100-01", "1/1/28", "access", "5F-B04 / 5F-S12", None, None, 99, "down", "auto", None, None, "off", 0.0, 0, None, now),
                ("SW-5F-6100-01", "1/1/29", "access", "5F-B05 / 5F-S13", "00:1b:44:22:4c:05", "10.10.10.205", 10, "up", "1000M", "IP Phone + PC", "Cisco-CP-8841 (Ext 5205)", "delivering", 6.2, 0, None, now),
                ("SW-5F-6100-01", "1/1/30", "access", "5F-B06 / 5F-S14", "00:1b:44:22:4c:06", "10.10.10.206", 10, "up", "1000M", "IP Phone", "Cisco-CP-8841 (Ext 5206)", "delivering", 6.4, 0, None, now),
                ("SW-5F-6100-01", "1/1/44", "access", "5F-M01 玉山會議室", "00:1b:44:99:01:01", "10.10.20.51", 20, "up", "1000M", "IP Phone", "Polycom-Trio-8800", "delivering", 12.4, 0, None, now),
                ("SW-5F-6100-01", "1/1/48", "access", "5F-P01 事務機", "a4:5d:36:cc:88:01", "10.10.40.24", 40, "up", "1000M", "Printer", "Ricoh-MP-C4504", "off", 0.0, 0, None, now),
                ("SW-5F-6100-01", "1/1/49", "uplink", "Uplink -> CORE-8100-01:1/1/1", "90:20:c2:81:00:01", "10.10.254.1", 1, "up", "10G", "Core Switch", "core-8100-01.corp.local", "off", 0.0, 0, None, now),
                ("SW-5F-6100-01", "1/1/50", "uplink", "Uplink -> CORE-8100-01:1/1/2", "90:20:c2:81:00:02", "10.10.254.1", 1, "up", "10G", "Core Switch", "core-8100-01.corp.local", "off", 0.0, 0, None, now),
                # SW-6F-6100-01 (48P PoE+)
                ("SW-6F-6100-01", "1/1/1", "access", "6F-A01 / 6F-S01", "00:1b:44:66:1a:01", "10.10.10.111", 10, "up", "1000M", "IP Phone + PC", "Yealink-T46U (Ext 6101)", "delivering", 5.2, 0, None, now),
                ("SW-6F-6100-01", "1/1/2", "access", "6F-A02 / 6F-S02", "00:1b:44:66:1a:02", "10.10.10.112", 10, "up", "1000M", "IP Phone + PC", "Yealink-T46U (Ext 6102)", "delivering", 5.0, 0, None, now),
                ("SW-6F-6100-01", "1/1/3", "access", "6F-A03 / 6F-S03", None, None, 10, "down", "auto", None, None, "searching", 0.0, 0, "Port Link Down", now),
                ("SW-6F-6100-01", "1/1/4", "access", "6F-A04 / 6F-S04", "00:1b:44:66:1a:04", "10.10.10.114", 10, "up", "1000M", "IP Phone + PC", "Yealink-T46U (Ext 6104)", "delivering", 5.3, 0, None, now),
                ("SW-6F-6100-01", "1/1/17", "access", "6F-B01 / 6F-S05", "00:1b:44:66:2b:01", "10.10.10.121", 10, "up", "1000M", "IP Phone + PC", "Yealink-T46U (Ext 6201)", "delivering", 5.1, 0, None, now),
                ("SW-6F-6100-01", "1/1/18", "access", "6F-B02 / 6F-S06", "00:1b:44:66:2b:02", "10.10.10.122", 10, "up", "1000M", "PC", "HR-ADMIN-PC02", "off", 0.0, 0, None, now),
                ("SW-6F-6100-01", "1/1/19", "access", "6F-B03 / 6F-S07", "c8:2a:14:77:00:99", "10.10.50.88", 50, "up", "1000M", "Unknown", "TP-Link-MiniSwitch", "off", 0.0, 1, "財務區偵測到未授權 MAC / 疑似私接小型交換器", now),
                ("SW-6F-6100-01", "1/1/20", "access", "6F-B04 / 6F-S08", "00:1b:44:66:3c:02", "10.10.50.14", 50, "up", "1000M", "IP Phone + PC", "Yealink-T46U (Ext 6302)", "delivering", 5.5, 0, None, now),
                ("SW-6F-6100-01", "1/1/49", "uplink", "Uplink -> CORE-8100-01:1/1/3", "90:20:c2:81:00:03", "10.10.254.1", 1, "up", "10G", "Core Switch", "core-8100-01.corp.local", "off", 0.0, 0, None, now),
                ("SW-6F-6100-01", "1/1/50", "uplink", "Uplink -> CORE-8100-01:1/1/4", "90:20:c2:81:00:04", "10.10.254.1", 1, "up", "10G", "Core Switch", "core-8100-01.corp.local", "off", 0.0, 0, None, now),
            ]
            conn.executemany(
                """INSERT INTO active_bindings (
                    switch_id, switch_port, port_role, port_description, mac_address, ip_address, vlan,
                    port_status, speed_mbps, lldp_device_type, lldp_neighbor, poe_status, poe_watts,
                    anomaly_flag, anomaly_reason, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (switch_id, switch_port) DO UPDATE SET
                    port_role = EXCLUDED.port_role,
                    port_description = EXCLUDED.port_description,
                    mac_address = EXCLUDED.mac_address,
                    ip_address = EXCLUDED.ip_address,
                    vlan = EXCLUDED.vlan,
                    port_status = EXCLUDED.port_status,
                    speed_mbps = EXCLUDED.speed_mbps,
                    lldp_device_type = EXCLUDED.lldp_device_type,
                    lldp_neighbor = EXCLUDED.lldp_neighbor,
                    poe_status = EXCLUDED.poe_status,
                    poe_watts = EXCLUDED.poe_watts,
                    anomaly_flag = EXCLUDED.anomaly_flag,
                    anomaly_reason = EXCLUDED.anomaly_reason,
                    last_seen = EXCLUDED.last_seen""",
                populated,
            )

            conn.executemany(
                "INSERT INTO audit_logs (event_type, operator, target_ref, detail, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                [
                    ("scan", "scheduler", "CORE-8100-01", "已建立 Aruba CX 8100 (24P 10G) 核心交換器與 2 台 Aruba CX 6100 (48P PoE+) 共 132 個實體埠拓撲", "info", now),
                    ("alert", "scheduler", "SW-5F-6100-01:1/1/3", "座位 5F-S03 (王柏翰) 偵測到未授權 MAC de:ad:be:ef:99:13，已標記黃燈告警", "warning", now),
                    ("alert", "scheduler", "SW-6F-6100-01:1/1/19", "座位 6F-S07 (賴美玲) 財務區偵測到異常接入 MAC c8:2a:14:77:00:99", "critical", now),
                ],
            )


db = Database(settings.database_url)
