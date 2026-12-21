"""資料庫抽象層：支援正式環境 PostgreSQL，並內建免安裝 SQLite Mock 資料庫。"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .config import settings
from .seed_data import build_seed_dataset


SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS floorplans (
    floor TEXT PRIMARY KEY,
    building_floor TEXT NOT NULL DEFAULT 'Area-A',
    unit_code TEXT NOT NULL DEFAULT 'A',
    display_name TEXT NOT NULL,
    dept_summary TEXT,
    rack_count INTEGER NOT NULL DEFAULT 1,
    idf_room TEXT,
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
    os_version TEXT,
    port_count INTEGER NOT NULL DEFAULT 48,
    uplink_count INTEGER NOT NULL DEFAULT 4,
    port_speed_spec TEXT DEFAULT '1G PoE+',
    poe_capable INTEGER DEFAULT 1,
    device_role TEXT DEFAULT 'access_switch',
    floor TEXT REFERENCES floorplans(floor),
    idf_room TEXT,
    rack_name TEXT,
    rack_unit TEXT,
    parent_device_id TEXT,
    uplink_port TEXT,
    parent_port TEXT,
    device_status TEXT NOT NULL DEFAULT 'up',
    cpu_pct REAL DEFAULT 0.0,
    mem_pct REAL DEFAULT 0.0,
    pos_x REAL,
    pos_y REAL,
    connected_clients INTEGER DEFAULT 0,
    zabbix_host_id TEXT,
    serial_number TEXT,
    asset_tag TEXT,
    purchase_date TEXT,
    warranty_expiry TEXT,
    maintenance_vendor TEXT,
    maintenance_contract_no TEXT,
    maintenance_expiry TEXT,
    snmp_enabled INTEGER DEFAULT 1,
    snmp_version TEXT,
    snmp_community TEXT,
    led_mode TEXT DEFAULT 'normal',
    ap_vlan INTEGER,
    ap_mac TEXT,
    ssh_enabled INTEGER DEFAULT 1,
    rest_api_enabled INTEGER DEFAULT 1,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS client_assets (
    asset_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    seat_id TEXT REFERENCES seats(seat_id),
    floor TEXT,
    emp_name TEXT,
    dept TEXT,
    mac_address TEXT,
    ip_address TEXT,
    manufacturer TEXT,
    model TEXT,
    serial_number TEXT,
    asset_tag TEXT,
    os_name TEXT,
    cpu_model TEXT,
    cpu_cores INTEGER DEFAULT 8,
    ram_gb INTEGER DEFAULT 16,
    storage_summary TEXT,
    disk_model TEXT,
    disk_type TEXT DEFAULT 'NVMe SSD',
    disk_health_status TEXT NOT NULL DEFAULT 'healthy',
    disk_health_pct INTEGER DEFAULT 100,
    disk_temp_c INTEGER DEFAULT 36,
    disk_bad_sectors INTEGER DEFAULT 0,
    disk_power_on_hours INTEGER DEFAULT 0,
    disk_detail TEXT,
    purchase_date TEXT,
    warranty_expiry TEXT,
    report_source TEXT DEFAULT 'powershell_gpo',
    last_reported_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS patch_panels (
    jack_id TEXT PRIMARY KEY,
    idf_room TEXT NOT NULL,
    rack_name TEXT DEFAULT 'Rack-01',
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
    seat_type TEXT NOT NULL DEFAULT 'workstation',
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
    ad_account TEXT,
    seat_id TEXT UNIQUE REFERENCES seats(seat_id),
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS active_bindings (
    switch_id TEXT NOT NULL REFERENCES network_devices(switch_id),
    switch_port TEXT NOT NULL,
    port_role TEXT DEFAULT 'access',
    port_description TEXT,
    mac_address TEXT,
    mac_vendor TEXT,
    ip_address TEXT,
    dhcp_hostname TEXT,
    vlan INTEGER,
    admin_status TEXT NOT NULL DEFAULT 'up',
    port_status TEXT NOT NULL DEFAULT 'down',
    speed_mbps TEXT,
    rx_mbps REAL DEFAULT 0.0,
    tx_mbps REAL DEFAULT 0.0,
    utilization_pct REAL DEFAULT 0.0,
    packet_loss_pct REAL DEFAULT 0.0,
    crc_errors INTEGER DEFAULT 0,
    lldp_device_type TEXT,
    lldp_neighbor TEXT,
    lldp_remote_port TEXT,
    mac_count INTEGER DEFAULT 1,
    tagged_vlans TEXT,
    poe_status TEXT DEFAULT 'off',
    poe_watts REAL DEFAULT 0.0,
    quarantined INTEGER DEFAULT 0,
    anomaly_flag INTEGER DEFAULT 0,
    anomaly_reason TEXT,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (switch_id, switch_port)
);

CREATE TABLE IF NOT EXISTS device_history (
    history_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    seat_id TEXT,
    switch_id TEXT,
    switch_port TEXT,
    mac_address TEXT,
    ip_address TEXT,
    old_value TEXT,
    new_value TEXT,
    detail TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS audit_logs (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    operator TEXT DEFAULT 'system',
    target_ref TEXT,
    detail TEXT NOT NULL,
    severity TEXT DEFAULT 'info',
    graylog_sent INTEGER DEFAULT 0,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS system_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at TEXT DEFAULT CURRENT_TIMESTAMP
);
"""


class Database:
    """輕量級資料庫封裝，同時支援 SQLite (本地模板) 與 PostgreSQL (Docker / 正式機)。"""

    def __init__(self, database_url: str) -> None:
        import os

        self.pg_host = os.getenv("POSTGRES_HOST", "").strip()
        self.pg_port = int(os.getenv("POSTGRES_PORT_INTERNAL", "5432") or "5432")
        self.pg_db = os.getenv("POSTGRES_DB", "netseat_db").strip()
        self.pg_user = os.getenv("POSTGRES_USER", "netseat").strip()
        self.pg_password = os.getenv("POSTGRES_PASSWORD", "")
        self.database_url = database_url
        self.is_postgres = bool(self.pg_host) or database_url.startswith("postgresql://") or database_url.startswith("postgres://")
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

            if self.pg_host:
                conn = psycopg.connect(
                    host=self.pg_host,
                    port=self.pg_port,
                    dbname=self.pg_db,
                    user=self.pg_user,
                    password=self.pg_password,
                    row_factory=dict_row,
                )
            else:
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

    def get_setting(self, key: str, default: str = "") -> str:
        row = self.fetch_one("SELECT setting_value FROM system_settings WHERE setting_key = ?", (key,))
        return str(row["setting_value"]) if row else default

    def set_setting(self, key: str, value: str, now: str) -> None:
        self.execute(
            """INSERT INTO system_settings (setting_key, setting_value, updated_at)
               VALUES (?, ?, ?)
               ON CONFLICT (setting_key) DO UPDATE SET
               setting_value = EXCLUDED.setting_value, updated_at = EXCLUDED.updated_at""",
            (key, str(value), now),
        )

    def _insert_rows(self, conn: Any, table: str, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        cols = list(rows[0].keys())
        placeholders = ", ".join("?" for _ in cols)
        sql = f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({placeholders})"
        conn.executemany(sql, [tuple(r[c] for c in cols) for r in rows])

    def init_mock_sqlite_if_empty(self) -> None:
        """啟動時自動執行 PostgreSQL 欄位無痛升級；本地 SQLite 模式下自動建立資料表並匯入展示資料。"""
        if self.is_postgres:
            with self.connection() as conn:
                cur = conn.cursor()
                cur.execute("ALTER TABLE network_devices ADD COLUMN IF NOT EXISTS snmp_version VARCHAR(8)")
                cur.execute("ALTER TABLE network_devices ADD COLUMN IF NOT EXISTS snmp_community VARCHAR(64)")
                cur.execute("ALTER TABLE network_devices ADD COLUMN IF NOT EXISTS led_mode VARCHAR(16) DEFAULT 'normal'")
                cur.execute("ALTER TABLE network_devices ADD COLUMN IF NOT EXISTS ap_vlan INTEGER")
                cur.execute("ALTER TABLE network_devices ADD COLUMN IF NOT EXISTS ap_mac VARCHAR(32)")
                cur.execute("ALTER TABLE active_bindings ADD COLUMN IF NOT EXISTS lldp_remote_port VARCHAR(40)")
                cur.execute("ALTER TABLE active_bindings ADD COLUMN IF NOT EXISTS mac_count INTEGER DEFAULT 1")
                cur.execute("ALTER TABLE active_bindings ADD COLUMN IF NOT EXISTS tagged_vlans VARCHAR(160)")
            return
        with self.connection() as conn:
            # 檢查是否為舊版結構，若是則升級重建 mock DB
            existing_tables = {
                r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "floorplans" in existing_tables:
                cols = {r[1] for r in conn.execute("PRAGMA table_info(network_devices)").fetchall()}
                ab_cols = {r[1] for r in conn.execute("PRAGMA table_info(active_bindings)").fetchall()}
                if "maintenance_expiry" not in cols or "snmp_version" not in cols or "led_mode" not in cols or "mac_count" not in ab_cols or "client_assets" not in existing_tables:
                    conn.execute("PRAGMA foreign_keys = OFF;")
                    for t in list(existing_tables):
                        if not t.startswith("sqlite_"):
                            conn.execute(f"DROP TABLE IF EXISTS {t}")
                    conn.execute("PRAGMA foreign_keys = ON;")

            conn.executescript(SQLITE_SCHEMA)
            count = conn.execute("SELECT COUNT(*) FROM network_devices").fetchone()[0]
            if count > 0:
                return

            dataset = build_seed_dataset()
            for table in (
                "floorplans",
                "network_devices",
                "patch_panels",
                "seats",
                "employees",
                "client_assets",
                "active_bindings",
                "device_history",
                "audit_logs",
                "system_settings",
            ):
                self._insert_rows(conn, table, dataset[table])


db = Database(settings.database_url)
