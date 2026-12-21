"""核心探索、遠端控制、資安偵測與根因分析 (RCA) 服務。

串聯核心/接入交換器、邊界防火牆、無線基地台、目錄/DHCP 服務、NMS 監控與 GELF 日誌轉發。
"""

from __future__ import annotations

import re
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..collectors.aruba_aoscx_collector import Aruba8100CoreArpCollector
from ..collectors.base import ArpDhcpCollector, SwitchCollector
from ..collectors.dhcp_firewall_collector import PaloAltoArpCollector, WindowsDhcpCollector
from ..collectors.mock_collector import MockArpDhcpCollector, MockSwitchCollector
from ..collectors.netmiko_collector import NetmikoSwitchCollector
from ..collectors.snmp_collector import (
    SnmpArpCollector,
    SnmpSwitchCollector,
    is_snmp_configured,
    is_wireless_ap_candidate,
)
from ..collectors.zabbix_collector import ZabbixTelemetryClient
from ..config import settings
from ..database import Database
from .graylog_client import send_gelf_log
from .webhook_alert import send_alert_webhook

# 常見非授權消費級路由器 / 小型交換器 OUI 前綴（用於加強 Rogue Device 辨識）
ROGUE_OUI_HINTS = {
    "c8:2a:14": "TP-Link Tech",
    "b0:be:76": "Tenda / TP-Link Router",
    "14:cc:20": "TP-Link Tech",
    "f4:ec:38": "TP-Link Tech",
    "00:1e:58": "D-Link Consumer",
    "e8:de:27": "TP-Link Consumer",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class DiscoveryService:
    """根據 DISCOVERY_MODE 與 DISCOVERY_PROTOCOL 自動切換 Mock、SNMP (v2c/v3) 或 SSH 正式採集器。"""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.inventory_raw: dict[str, Any] = {}
        self.active_protocol: str = "mock"
        self.switch_collector, self.arp_collectors = self._build_collectors()
        self.zabbix = ZabbixTelemetryClient()
        if not settings.is_mock:
            try:
                self.sync_inventory_to_db(force=False)
            except Exception:
                pass

    def _load_yaml_inventory(self) -> dict[str, Any]:
        import yaml

        inv_file = Path(settings.inventory_path)
        if not inv_file.exists():
            return {}
        data = yaml.safe_load(inv_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}

    @staticmethod
    def _is_example_inventory(raw: dict[str, Any]) -> bool:
        """判斷掛載的 YAML 是否仍為未修改的範例範本（所有裝置皆為 *.example.local）。"""
        hosts: list[str] = []
        for sec in ("firewall", "core_switches", "access_switches", "servers", "wireless_aps"):
            for item in (raw.get(sec) or []):
                if isinstance(item, dict) and item.get("hostname"):
                    hosts.append(str(item["hostname"]).lower())
        return bool(hosts) and all(h.endswith(".example.local") for h in hosts)

    def _should_use_snmp(self) -> bool:
        if settings.discovery_protocol == "snmp":
            return True
        if settings.discovery_protocol == "ssh":
            return False
        return is_snmp_configured()

    def _build_collectors(self) -> tuple[SwitchCollector, list[ArpDhcpCollector]]:
        if settings.is_mock:
            self.active_protocol = "mock"
            return MockSwitchCollector(self.db), [MockArpDhcpCollector(self.db)]

        raw = self._load_yaml_inventory()
        self.inventory_raw = raw
        is_example = self._is_example_inventory(raw)

        # 若 YAML 仍為未修改的範例檔，避免把 10.0.254.* 範例設備塞入採集清單
        switch_inv: dict[str, dict[str, Any]] = {}
        if not is_example:
            all_switches = (raw.get("core_switches", []) or []) + (raw.get("access_switches", []) or [])
            switch_inv = {item["switch_id"]: dict(item) for item in all_switches if item.get("switch_id")}

        # 同時載入資料庫中所有納管交換器（含透過網頁「＋ 新增設備」加入的設備與個別 SNMP 版本設定）
        db_core_ips: list[tuple[str, dict[str, Any]]] = []
        has_device_snmp = False
        try:
            db_sw = self.db.fetch_all(
                "SELECT switch_id, hostname, mgmt_ip, vendor, model, poe_capable, device_role, snmp_version, snmp_community "
                "FROM network_devices WHERE device_role IN ('core_switch', 'access_switch', 'firewall')"
            )
            for row in db_sw:
                sid = row["switch_id"]
                d_snmp_ver = (row.get("snmp_version") or "").strip() or None
                d_snmp_comm = (row.get("snmp_community") or "").strip() or None
                if d_snmp_ver in ("2", "2c", "3") or d_snmp_comm:
                    has_device_snmp = True
                info = {
                    "switch_id": sid,
                    "hostname": row["hostname"],
                    "mgmt_ip": str(row["mgmt_ip"]),
                    "vendor": row["vendor"] or "aruba_aoscx",
                    "model": row["model"] or "Managed Switch",
                    "poe_capable": bool(row.get("poe_capable", True)),
                    "snmp_version": d_snmp_ver,
                    "snmp_community": d_snmp_comm,
                    "ssh_port": 22,
                }
                if row["device_role"] in ("core_switch", "access_switch"):
                    if sid in switch_inv:
                        if d_snmp_ver:
                            switch_inv[sid]["snmp_version"] = d_snmp_ver
                        if d_snmp_comm:
                            switch_inv[sid]["snmp_community"] = d_snmp_comm
                    else:
                        switch_inv[sid] = info
                if row["device_role"] in ("core_switch", "firewall"):
                    db_core_ips.append((str(row["mgmt_ip"]), info))
        except Exception:
            pass

        use_snmp = self._should_use_snmp() or (settings.discovery_protocol == "auto" and has_device_snmp)
        self.active_protocol = "snmp" if use_snmp else "ssh"

        arp_sources: list[ArpDhcpCollector] = []
        if use_snmp:
            seen_arp_hosts: set[str] = set()
            for ip, dev_info in db_core_ips:
                if ip not in seen_arp_hosts:
                    arp_sources.append(SnmpArpCollector(ip, dev_info))
                    seen_arp_hosts.add(ip)
            # 若尚未定義核心交換器，對接入交換器也可嘗試 SNMP ARP（不報錯）
            if not seen_arp_hosts:
                for dev_info in switch_inv.values():
                    ip = str(dev_info["mgmt_ip"])
                    if ip not in seen_arp_hosts:
                        arp_sources.append(SnmpArpCollector(ip, dev_info))
                        seen_arp_hosts.add(ip)
        elif not is_example:
            arp_cfg = raw.get("arp_and_dhcp_sources", {}) or {}
            if arp_cfg.get("aruba_8100_core_arp", {}).get("enabled"):
                core_id = arp_cfg["aruba_8100_core_arp"].get("switch_id")
                if core_id in switch_inv:
                    arp_sources.append(Aruba8100CoreArpCollector(str(switch_inv[core_id]["mgmt_ip"])))
            if arp_cfg.get("palo_alto_firewall", {}).get("enabled"):
                pa = arp_cfg["palo_alto_firewall"]
                arp_sources.append(PaloAltoArpCollector(host=pa.get("host"), verify_ssl=pa.get("verify_ssl", False)))
            if arp_cfg.get("windows_dhcp", {}).get("enabled"):
                wd = arp_cfg["windows_dhcp"]
                arp_sources.append(WindowsDhcpCollector(scopes=wd.get("scopes")))

        collector: SwitchCollector = SnmpSwitchCollector(switch_inv) if use_snmp else NetmikoSwitchCollector(switch_inv)
        return collector, arp_sources

    def sync_inventory_to_db(self, force: bool = False) -> dict[str, Any]:
        """將 devices_inventory.yaml 內定義的樓層、防火牆、核心/接入交換器、伺服器與 AP 同步寫入資料庫。"""
        raw = self._load_yaml_inventory()
        self.inventory_raw = raw
        if not raw:
            return {"synced_devices": 0, "synced_floors": 0, "inventory_exists": Path(settings.inventory_path).exists(), "skipped_example": False}

        if not force and self._is_example_inventory(raw):
            # 避免清空資料後又把未修改的 devices_inventory.example.yaml (10.0.254.*) 自動塞回資料庫
            self.switch_collector, self.arp_collectors = self._build_collectors()
            return {"synced_devices": 0, "synced_floors": 0, "inventory_exists": True, "skipped_example": True}

        now = _now_iso()
        role_sections = [
            ("firewall", "firewall", 8, 2, False),
            ("core_switches", "core_switch", 24, 4, False),
            ("access_switches", "access_switch", 48, 4, True),
            ("servers", "server", 2, 0, False),
            ("wireless_aps", "wireless_ap", 1, 0, False),
        ]

        floors_seen: set[str] = set()
        synced_devices = 0
        for sec_key, role, def_ports, def_uplinks, def_poe in role_sections:
            for item in (raw.get(sec_key) or []):
                if not isinstance(item, dict) or not item.get("switch_id") or not item.get("mgmt_ip"):
                    continue
                floor = (item.get("floor") or "").strip() or None
                idf_room = (item.get("idf_room") or (f"{floor}-IDF" if floor else "MDF")).strip()
                rack_count = int(item.get("rack_count") or 1)
                if floor and floor not in floors_seen:
                    b_floor = floor.split("-")[0] if "-" in floor else floor
                    u_code = f"-{floor.split('-')[1]}" if "-" in floor else "-1"
                    self.db.execute(
                        """INSERT INTO floorplans (floor, building_floor, unit_code, display_name, rack_count, idf_room, updated_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?)
                           ON CONFLICT (floor) DO UPDATE SET
                             rack_count = GREATEST(floorplans.rack_count, EXCLUDED.rack_count),
                             idf_room = COALESCE(floorplans.idf_room, EXCLUDED.idf_room)"""
                        if self.db.is_postgres
                        else """INSERT INTO floorplans (floor, building_floor, unit_code, display_name, rack_count, idf_room, updated_at)
                                VALUES (?, ?, ?, ?, ?, ?, ?)
                                ON CONFLICT (floor) DO NOTHING""",
                        (floor, b_floor, u_code, f"{floor} 辦公區", rack_count, idf_room, now),
                    )
                    floors_seen.add(floor)

                parent_dev = item.get("parent_device_id")
                parent_port = item.get("parent_port")
                uplink_to = str(item.get("uplink_to") or "").strip()
                if uplink_to and ":" in uplink_to and not parent_dev:
                    parent_dev, parent_port = uplink_to.split(":", 1)

                sid = str(item["switch_id"]).strip()
                hostname = str(item.get("hostname") or f"{sid.lower()}.local").strip()
                mgmt_ip = str(item["mgmt_ip"]).strip()
                vendor = str(item.get("vendor") or ("aruba_aoscx" if "switch" in role else role)).strip()
                model = str(item.get("model") or role).strip()
                os_ver = str(item.get("os_version") or "").strip() or None
                port_count = int(item.get("port_count") or def_ports)
                uplink_count = int(item.get("uplink_ports") or item.get("uplink_count") or def_uplinks)
                poe_cap = bool(item.get("poe_capable", def_poe))
                rack_name = str(item.get("rack") or item.get("rack_name") or "Rack-01").strip()
                rack_unit = str(item.get("rack_unit") or "U1").strip()
                y_snmp_ver = str(item.get("snmp_version") or "").strip().lower() or None
                if y_snmp_ver == "auto":
                    y_snmp_ver = None
                y_snmp_comm = str(item.get("snmp_community") or "").strip() or None

                self.db.execute(
                    """INSERT INTO network_devices (
                        switch_id, hostname, mgmt_ip, vendor, model, os_version,
                        port_count, uplink_count, poe_capable, device_role,
                        floor, idf_room, rack_name, rack_unit,
                        parent_device_id, parent_port, snmp_version, snmp_community, device_status, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'up', ?)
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
                        parent_device_id = COALESCE(EXCLUDED.parent_device_id, network_devices.parent_device_id),
                        parent_port = COALESCE(EXCLUDED.parent_port, network_devices.parent_port),
                        snmp_version = COALESCE(EXCLUDED.snmp_version, network_devices.snmp_version),
                        snmp_community = COALESCE(EXCLUDED.snmp_community, network_devices.snmp_community)""",
                    (
                        sid, hostname, mgmt_ip, vendor, model, os_ver,
                        port_count, uplink_count, self._bool_val(poe_cap), role,
                        floor, idf_room, rack_name, rack_unit,
                        parent_dev, parent_port, y_snmp_ver, y_snmp_comm, now,
                    ),
                )
                synced_devices += 1

        # 重新建立採集器清單
        self.switch_collector, self.arp_collectors = self._build_collectors()
        return {"synced_devices": synced_devices, "synced_floors": len(floors_seen), "inventory_exists": True, "skipped_example": False}

    def get_discovery_status(self) -> dict[str, Any]:
        inv_path = Path(settings.inventory_path)
        raw = self._load_yaml_inventory() if inv_path.exists() else {}
        yaml_devs = sum(
            len(raw.get(k) or [])
            for k in ("firewall", "core_switches", "access_switches", "servers", "wireless_aps")
        )
        db_devs = self.db.fetch_one("SELECT COUNT(*) AS c FROM network_devices") or {"c": 0}
        db_sw = self.db.fetch_one(
            "SELECT COUNT(*) AS c FROM network_devices WHERE device_role IN ('core_switch', 'access_switch')"
        ) or {"c": 0}
        return {
            "discovery_mode": settings.discovery_mode,
            "discovery_protocol": settings.discovery_protocol,
            "active_protocol": self.active_protocol,
            "snmp_configured": is_snmp_configured(),
            "snmp_version": settings.snmp_version,
            "snmp_auth_protocol": settings.snmp_v3_auth_protocol if settings.snmp_version == "3" else None,
            "snmp_priv_protocol": settings.snmp_v3_priv_protocol if settings.snmp_version == "3" else None,
            "inventory_path": str(inv_path),
            "inventory_exists": inv_path.exists(),
            "yaml_is_example": self._is_example_inventory(raw),
            "yaml_devices_count": yaml_devs,
            "db_devices_count": int(db_devs["c"]),
            "db_switches_count": int(db_sw["c"]),
            "ssh_username_configured": bool(settings.switch_ssh_username),
            "ssh_password_configured": bool(settings.switch_ssh_password and settings.switch_ssh_password != "CHANGE_ME"),
            "arp_collectors_count": len(self.arp_collectors),
        }

    def _bool_val(self, val: bool) -> Any:
        return bool(val) if self.db.is_postgres else (1 if val else 0)

    def log_audit(
        self,
        event_type: str,
        operator: str,
        target_ref: str,
        detail: str,
        severity: str = "info",
        extra: dict[str, Any] | None = None,
    ) -> None:
        now = _now_iso()
        graylog_enabled = self.db.get_setting("graylog_enabled", "true").lower() == "true"
        gelf_res = (
            send_gelf_log(event_type, operator, target_ref, detail, severity, extra)
            if graylog_enabled
            else {"sent": False}
        )
        self.db.execute(
            "INSERT INTO audit_logs (event_type, operator, target_ref, detail, severity, graylog_sent, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (event_type, operator, target_ref, detail, severity, self._bool_val(bool(gelf_res.get("sent"))), now),
        )

    def record_history(
        self,
        event_type: str,
        detail: str,
        seat_id: str | None = None,
        switch_id: str | None = None,
        switch_port: str | None = None,
        mac_address: str | None = None,
        ip_address: str | None = None,
        old_value: str | None = None,
        new_value: str | None = None,
    ) -> None:
        self.db.execute(
            """INSERT INTO device_history
               (event_type, seat_id, switch_id, switch_port, mac_address, ip_address, old_value, new_value, detail, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (event_type, seat_id, switch_id, switch_port, mac_address, ip_address, old_value, new_value, detail, _now_iso()),
        )

    def run_full_scan(self, simulate_event: bool = False, operator: str = "scheduler") -> dict[str, Any]:
        """執行一輪全網自動探索：正式模式下先同步 YAML 清冊至資料庫，再掃描交換器並寫入最新埠位狀態。"""
        now = _now_iso()
        auto_block = self.db.get_setting("auto_block_rogue", "false").lower() == "true"
        quarantine_vlan = int(self.db.get_setting("quarantine_vlan", "999") or "999")

        synced_count = 0
        if not settings.is_mock:
            sync_res = self.sync_inventory_to_db()
            synced_count = sync_res.get("synced_devices", 0)

        switches = self.db.fetch_all(
            "SELECT switch_id, hostname, mgmt_ip, vendor, device_role, device_status, floor, idf_room FROM network_devices "
            "WHERE device_role IN ('core_switch', 'access_switch') ORDER BY device_role, switch_id"
        )

        arp_map = {}
        scan_errors: list[str] = []
        for collector in self.arp_collectors:
            try:
                arp_map.update(collector.collect_arp_table())
            except Exception as exc:
                scan_errors.append(f"ARP/DHCP 擷取失敗 ({collector.__class__.__name__}): {exc}")

        seat_rows = self.db.fetch_all(
            """
            SELECT s.seat_id, s.seat_type, s.expected_mac, p.switch_id, p.switch_port, e.name AS emp_name
            FROM seats s
            JOIN patch_panels p ON p.jack_id = s.jack_id
            LEFT JOIN employees e ON e.seat_id = s.seat_id
            """
        )
        expected_by_port = {(r["switch_id"], r["switch_port"]): r for r in seat_rows}

        prev_rows = self.db.fetch_all("SELECT * FROM active_bindings")
        prev_map = {(r["switch_id"], r["switch_port"]): r for r in prev_rows}

        updated_ports = 0
        anomalies: list[dict[str, Any]] = []
        auto_blocked_count = 0

        for sw in switches:
            sw_id = sw["switch_id"]
            try:
                if isinstance(self.switch_collector, MockSwitchCollector):
                    ports = self.switch_collector.collect_ports(sw_id, simulate_event=simulate_event)
                else:
                    ports = self.switch_collector.collect_ports(sw_id)
                if not settings.is_mock:
                    self.db.execute("UPDATE network_devices SET device_status = 'up' WHERE switch_id = ?", (sw_id,))
            except Exception as exc:
                err_msg = f"{sw_id} ({sw.get('mgmt_ip')}): {exc}"
                scan_errors.append(err_msg)
                if not settings.is_mock:
                    self.db.execute("UPDATE network_devices SET device_status = 'down' WHERE switch_id = ?", (sw_id,))
                self.log_audit("scan_error", operator, sw_id, f"交換器連線/掃描失敗：{err_msg}", "warning")
                continue

            for port in ports:
                key = (port.switch_id, port.switch_port)
                prev = prev_map.get(key) or {}
                mac_norm = port.mac_address.lower() if port.mac_address else None
                arp_rec = arp_map.get(mac_norm) if mac_norm else None
                ip_addr = arp_rec.ip_address if arp_rec else (str(prev.get("ip_address")) if port.port_status == "up" and prev.get("ip_address") else None)
                dhcp_host = arp_rec.hostname if arp_rec else prev.get("dhcp_hostname")

                seat_meta = expected_by_port.get(key)
                seat_id = seat_meta["seat_id"] if seat_meta else None
                expected_mac = (
                    str(seat_meta["expected_mac"]).lower()
                    if seat_meta and seat_meta["expected_mac"]
                    else None
                )

                anomaly_flag = False
                anomaly_reason: str | None = None
                is_quarantined = bool(prev.get("quarantined"))
                port_status = port.port_status
                admin_status = port.admin_status
                vlan_val = port.vlan

                # 1. 非法設備偵測 (Rogue Device Detection)
                oui_prefix = mac_norm[:8] if mac_norm and len(mac_norm) >= 8 else ""
                if port_status == "up" and mac_norm and seat_meta:
                    if expected_mac and mac_norm != expected_mac:
                        anomaly_flag = True
                        vendor_hint = ROGUE_OUI_HINTS.get(oui_prefix) or port.mac_vendor or "未知設備"
                        anomaly_reason = f"MAC 與資產登錄 ({expected_mac}) 不符，偵測到未授權裝置 ({mac_norm} / {vendor_hint})"
                    elif not expected_mac and seat_meta.get("seat_type") == "vacant":
                        anomaly_flag = True
                        vendor_hint = ROGUE_OUI_HINTS.get(oui_prefix) or port.mac_vendor or "未知設備"
                        anomaly_reason = f"空位資訊座偵測到非法設備接入 ({mac_norm} / {vendor_hint})"

                if anomaly_flag:
                    anomalies.append(
                        {
                            "seat_id": seat_id,
                            "emp_name": seat_meta["emp_name"] if seat_meta else None,
                            "switch_id": port.switch_id,
                            "switch_port": port.switch_port,
                            "mac_address": mac_norm,
                            "expected_mac": expected_mac,
                            "ip_address": ip_addr,
                            "reason": anomaly_reason,
                        }
                    )
                    # 若開啟自動阻斷策略，自動將非法埠位隔離至 Quarantine VLAN 或關閉
                    if auto_block and not is_quarantined:
                        self.switch_collector.change_vlan(port.switch_id, port.switch_port, quarantine_vlan)
                        vlan_val = quarantine_vlan
                        is_quarantined = True
                        auto_blocked_count += 1
                        anomaly_reason = f"{anomaly_reason} [已自動隔離至 VLAN {quarantine_vlan}]"
                        self.record_history(
                            "port_blocked",
                            f"系統自動阻斷非法設備：{port.switch_id} {port.switch_port} 已切至隔離 VLAN {quarantine_vlan}",
                            seat_id=seat_id,
                            switch_id=port.switch_id,
                            switch_port=port.switch_port,
                            mac_address=mac_norm,
                            ip_address=ip_addr,
                            old_value=str(port.vlan),
                            new_value=f"VLAN {quarantine_vlan}",
                        )
                elif port_status == "down" and seat_meta and seat_meta.get("emp_name"):
                    anomaly_reason = "Port Link Down（同仁外出或網路線鬆脫）"
                elif port_status == "admin-down":
                    anomaly_reason = "埠位已由管理員手動停用 (Admin Shutdown)"
                elif prev.get("port_role") == "uplink" and float(port.utilization_pct or 0) >= float(self.db.get_setting("traffic_warn_pct", "75")):
                    anomaly_reason = f"上行鏈路負載偏高 ({port.utilization_pct}%)，封包遺失率 {port.packet_loss_pct}%"

                # 2. 紀錄狀態變化至 device_history（插拔 / IP 變更 / MAC 異動）
                prev_status = prev.get("port_status")
                if prev_status and prev_status != port_status and seat_id:
                    ev = "link_up" if port_status == "up" else "link_down"
                    self.record_history(
                        ev,
                        f"座位 {seat_id} ({port.switch_id} {port.switch_port}) 連線狀態由 {prev_status} 變更為 {port_status}",
                        seat_id=seat_id,
                        switch_id=port.switch_id,
                        switch_port=port.switch_port,
                        mac_address=mac_norm or prev.get("mac_address"),
                        ip_address=ip_addr,
                        old_value=prev_status,
                        new_value=port_status,
                    )
                elif (
                    port_status == "up"
                    and ip_addr
                    and prev.get("ip_address")
                    and str(prev.get("ip_address")) != str(ip_addr)
                    and seat_id
                ):
                    self.record_history(
                        "ip_change",
                        f"座位 {seat_id} 偵測到 IP 變更：{prev.get('ip_address')} → {ip_addr}",
                        seat_id=seat_id,
                        switch_id=port.switch_id,
                        switch_port=port.switch_port,
                        mac_address=mac_norm,
                        ip_address=ip_addr,
                        old_value=str(prev.get("ip_address")),
                        new_value=str(ip_addr),
                    )

                if port.lldp_device_type == "Wireless AP" or port.port_role_hint == "ap":
                    resolved_role = "ap"
                elif port.port_role_hint in ("uplink", "trunk", "hub"):
                    resolved_role = port.port_role_hint
                else:
                    resolved_role = prev.get("port_role") or ("trunk" if sw["device_role"] == "core_switch" else "access")

                self.db.execute(
                    """
                    INSERT INTO active_bindings (
                        switch_id, switch_port, port_role, mac_address, mac_vendor, ip_address, dhcp_hostname,
                        vlan, admin_status, port_status, speed_mbps, rx_mbps, tx_mbps, utilization_pct,
                        packet_loss_pct, crc_errors, lldp_device_type, lldp_neighbor, lldp_remote_port,
                        mac_count, tagged_vlans, poe_status, poe_watts,
                        quarantined, anomaly_flag, anomaly_reason, last_seen
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (switch_id, switch_port) DO UPDATE SET
                        port_role = CASE
                            WHEN EXCLUDED.port_role IN ('ap', 'uplink', 'trunk', 'hub') THEN EXCLUDED.port_role
                            WHEN active_bindings.port_role = 'hub' AND EXCLUDED.mac_count <= 1 THEN 'access'
                            ELSE active_bindings.port_role
                        END,
                        mac_address = EXCLUDED.mac_address,
                        mac_vendor = COALESCE(EXCLUDED.mac_vendor, active_bindings.mac_vendor),
                        ip_address = COALESCE(EXCLUDED.ip_address, active_bindings.ip_address),
                        dhcp_hostname = EXCLUDED.dhcp_hostname,
                        vlan = EXCLUDED.vlan,
                        admin_status = EXCLUDED.admin_status,
                        port_status = EXCLUDED.port_status,
                        speed_mbps = EXCLUDED.speed_mbps,
                        rx_mbps = EXCLUDED.rx_mbps,
                        tx_mbps = EXCLUDED.tx_mbps,
                        utilization_pct = EXCLUDED.utilization_pct,
                        packet_loss_pct = EXCLUDED.packet_loss_pct,
                        crc_errors = EXCLUDED.crc_errors,
                        lldp_device_type = EXCLUDED.lldp_device_type,
                        lldp_neighbor = EXCLUDED.lldp_neighbor,
                        lldp_remote_port = COALESCE(EXCLUDED.lldp_remote_port, active_bindings.lldp_remote_port),
                        mac_count = EXCLUDED.mac_count,
                        tagged_vlans = COALESCE(EXCLUDED.tagged_vlans, active_bindings.tagged_vlans),
                        poe_status = EXCLUDED.poe_status,
                        poe_watts = EXCLUDED.poe_watts,
                        quarantined = EXCLUDED.quarantined,
                        anomaly_flag = EXCLUDED.anomaly_flag,
                        anomaly_reason = EXCLUDED.anomaly_reason,
                        last_seen = EXCLUDED.last_seen
                    """,
                    (
                        port.switch_id,
                        port.switch_port,
                        resolved_role,
                        mac_norm,
                        port.mac_vendor,
                        port.lldp_mgmt_ip or ip_addr,
                        dhcp_host or port.lldp_neighbor,
                        vlan_val,
                        admin_status,
                        port_status,
                        port.speed_mbps,
                        port.rx_mbps,
                        port.tx_mbps,
                        port.utilization_pct,
                        port.packet_loss_pct,
                        port.crc_errors,
                        port.lldp_device_type,
                        port.lldp_neighbor,
                        port.lldp_remote_port,
                        port.mac_count,
                        port.tagged_vlans,
                        port.poe_status,
                        port.poe_watts,
                        self._bool_val(is_quarantined),
                        self._bool_val(anomaly_flag),
                        anomaly_reason,
                        now,
                    ),
                )
                updated_ports += 1

                # 若交換器埠位透過 LLDP/備註偵測到無線 AP，自動寫入/更新至 network_devices 方便納管
                if not settings.is_mock and is_wireless_ap_candidate(
                    neighbor=port.lldp_neighbor,
                    sys_desc=port.lldp_sys_desc,
                    lldp_type=port.lldp_device_type,
                ):
                    self._upsert_discovered_ap(
                        raw_name=port.lldp_neighbor or f"AP-{port.switch_id}-{port.switch_port.split('/')[-1]}",
                        ap_ip=port.lldp_mgmt_ip or ip_addr or "0.0.0.0",
                        ap_model=(port.lldp_sys_desc.strip()[:120] if port.lldp_sys_desc else "Wireless AP (LLDP)"),
                        speed_mbps=port.speed_mbps or "1000M",
                        floor=sw.get("floor"),
                        parent_switch_id=port.switch_id,
                        parent_port=port.switch_port,
                        vlan_val=vlan_val,
                        mac_norm=mac_norm,
                        is_up=(port_status == "up"),
                        now=now,
                    )

        # 從既有交換器埠位紀錄自動補齊無線 AP 清單，並依 LLDP 自動串聯交換器上下游拓撲
        synced_aps = self.sync_aps_from_switch_bindings(now=now)
        linked_switches = self.sync_switch_parents_from_lldp()

        # 同步 Zabbix 流量遙測
        zbx_summary = None
        if self.db.get_setting("zabbix_enabled", "true").lower() == "true":
            zbx_summary = self.zabbix.sync_into_database(self.db, now)

        mode_label = "模擬探索模式" if settings.is_mock else f"正式 {self.active_protocol.upper()} 掃描"
        if not switches:
            summary = (
                f"[{mode_label}] 目前資料庫尚無納管交換器（已同步 YAML {synced_count} 台）。"
                "請先設定 devices_inventory.yaml 並切換 DISCOVERY_MODE=production，或於介面點選「＋ 新增設備」。"
            )
        else:
            summary = (
                f"[{mode_label}] 掃描完成：納管 {len(switches)} 台交換器、更新 {updated_ports} 個實體埠，"
                f"自動同步 {synced_aps} 顆 AP、偵測到 {len(anomalies)} 筆異常"
                + (f"（已自動隔離 {auto_blocked_count} 埠）" if auto_blocked_count else "")
                + (f"；連線失敗 {len(scan_errors)} 筆（請查看稽核日誌）" if scan_errors else "")
            )
        self.log_audit("scan", operator, "ALL", summary, "warning" if (anomalies or scan_errors) else "info")

        for item in anomalies:
            send_alert_webhook(
                title=f"非法設備接入告警 ({item['seat_id']})",
                message=f"座位 {item['seat_id']} ({item['emp_name'] or '空位'}) 於 {item['switch_id']} {item['switch_port']} 偵測到 MAC {item['mac_address']}",
                severity="warning",
                extra=item,
            )

        return {
            "mode": settings.discovery_mode,
            "synced_devices": synced_count,
            "scanned_switches": len(switches),
            "updated_ports": updated_ports,
            "synced_aps": synced_aps,
            "linked_switches": linked_switches,
            "anomalies_count": len(anomalies),
            "auto_blocked_count": auto_blocked_count,
            "errors": scan_errors,
            "anomalies": anomalies,
            "zabbix": zbx_summary,
            "scanned_at": now,
            "message": summary,
        }

    def bounce_poe(self, switch_id: str, switch_port: str, operator: str, reason: str | None) -> dict[str, Any]:
        dev = self.db.fetch_one("SELECT poe_capable, model FROM network_devices WHERE switch_id = ?", (switch_id,))
        if dev and not bool(dev["poe_capable"]):
            raise ValueError(f"設備 {switch_id} ({dev['model']}) 不支援 PoE 供電重啟")
        result = self.switch_collector.bounce_poe(switch_id, switch_port)
        now = _now_iso()
        self.db.execute(
            "UPDATE active_bindings SET poe_status = 'delivering', last_seen = ? WHERE switch_id = ? AND switch_port = ?",
            (now, switch_id, switch_port),
        )
        self.log_audit(
            "poe_bounce",
            operator,
            f"{switch_id}:{switch_port}",
            f"執行 PoE 供電重啟 ({reason or 'IP Phone / 無線 AP 重開'}) - {result['message']}",
            "info",
        )
        return result

    def change_vlan(self, switch_id: str, switch_port: str, vlan: int, operator: str, reason: str | None) -> dict[str, Any]:
        prev = self.db.fetch_one(
            "SELECT vlan FROM active_bindings WHERE switch_id = ? AND switch_port = ?",
            (switch_id, switch_port),
        )
        result = self.switch_collector.change_vlan(switch_id, switch_port, vlan)
        now = _now_iso()
        self.db.execute(
            "UPDATE active_bindings SET vlan = ?, quarantined = ?, last_seen = ? WHERE switch_id = ? AND switch_port = ?",
            (vlan, self._bool_val(vlan == int(self.db.get_setting("quarantine_vlan", "999"))), now, switch_id, switch_port),
        )
        self.log_audit(
            "vlan_change",
            operator,
            f"{switch_id}:{switch_port}",
            f"切換 Port VLAN {prev['vlan'] if prev else '?'} → {vlan} ({reason or 'IT 維運調整'})",
            "info",
        )
        return result

    def set_port_admin_state(
        self, switch_id: str, switch_port: str, enabled: bool, operator: str, reason: str | None
    ) -> dict[str, Any]:
        result = self.switch_collector.set_port_admin_state(switch_id, switch_port, enabled)
        now = _now_iso()
        if enabled:
            self.db.execute(
                """UPDATE active_bindings SET admin_status = 'up', port_status = 'up', quarantined = ?,
                   anomaly_reason = NULL, last_seen = ? WHERE switch_id = ? AND switch_port = ?""",
                (self._bool_val(False), now, switch_id, switch_port),
            )
        else:
            self.db.execute(
                """UPDATE active_bindings SET admin_status = 'down', port_status = 'admin-down',
                   rx_mbps = 0, tx_mbps = 0, utilization_pct = 0, poe_status = 'off', poe_watts = 0,
                   anomaly_reason = ?, last_seen = ? WHERE switch_id = ? AND switch_port = ?""",
                (reason or "埠位已由管理員手動停用 (Admin Shutdown)", now, switch_id, switch_port),
            )
        seat_row = self.db.fetch_one(
            "SELECT s.seat_id FROM seats s JOIN patch_panels p ON p.jack_id = s.jack_id "
            "WHERE p.switch_id = ? AND p.switch_port = ?",
            (switch_id, switch_port),
        )
        self.record_history(
            "link_up" if enabled else "port_blocked",
            f"管理員 {operator} {'啟用' if enabled else '停用'}埠位 {switch_id} {switch_port} ({reason or '手動操作'})",
            seat_id=seat_row["seat_id"] if seat_row else None,
            switch_id=switch_id,
            switch_port=switch_port,
            old_value="down" if enabled else "up",
            new_value="up" if enabled else "admin-down",
        )
        self.log_audit(
            "port_enable" if enabled else "port_disable",
            operator,
            f"{switch_id}:{switch_port}",
            f"遠端{'啟用 (no shutdown)' if enabled else '停用 (shutdown)'}埠位 ({reason or '遠端故障排除'})",
            "info" if enabled else "warning",
        )
        return result

    def quarantine_port(
        self,
        switch_id: str,
        switch_port: str,
        quarantine: bool,
        mode: str,
        operator: str,
        reason: str | None,
    ) -> dict[str, Any]:
        """資安隔離/阻斷非法設備（支援 Shutdown 關閉埠位 或 切換至 Quarantine VLAN 999）。"""
        now = _now_iso()
        q_vlan = int(self.db.get_setting("quarantine_vlan", "999") or "999")
        seat_row = self.db.fetch_one(
            "SELECT s.seat_id FROM seats s JOIN patch_panels p ON p.jack_id = s.jack_id "
            "WHERE p.switch_id = ? AND p.switch_port = ?",
            (switch_id, switch_port),
        )
        if quarantine:
            if mode == "quarantine_vlan":
                res = self.switch_collector.change_vlan(switch_id, switch_port, q_vlan)
                self.db.execute(
                    """UPDATE active_bindings SET vlan = ?, quarantined = ?, anomaly_flag = ?,
                       anomaly_reason = ?, last_seen = ? WHERE switch_id = ? AND switch_port = ?""",
                    (q_vlan, self._bool_val(True), self._bool_val(True), f"資安隔離中 (VLAN {q_vlan})：{reason or '非法設備阻斷'}", now, switch_id, switch_port),
                )
            else:
                res = self.switch_collector.set_port_admin_state(switch_id, switch_port, enabled=False)
                self.db.execute(
                    """UPDATE active_bindings SET admin_status = 'down', port_status = 'admin-down',
                       quarantined = ?, anomaly_flag = ?, poe_status = 'off', poe_watts = 0,
                       rx_mbps = 0, tx_mbps = 0, utilization_pct = 0,
                       anomaly_reason = ?, last_seen = ? WHERE switch_id = ? AND switch_port = ?""",
                    (self._bool_val(True), self._bool_val(True), f"已資安阻斷停用 (Shutdown)：{reason or '非法設備阻斷'}", now, switch_id, switch_port),
                )
            self.record_history(
                "port_blocked",
                f"資安阻斷非法設備：{switch_id} {switch_port} ({mode})",
                seat_id=seat_row["seat_id"] if seat_row else None,
                switch_id=switch_id,
                switch_port=switch_port,
                new_value=f"quarantined ({mode})",
            )
            self.log_audit(
                "rogue_block",
                operator,
                f"{switch_id}:{switch_port}",
                f"已對非法設備執行阻斷 ({mode})：{reason or '未授權裝置'}",
                "critical",
            )
            return res

        # 解除隔離
        res = self.switch_collector.set_port_admin_state(switch_id, switch_port, enabled=True)
        self.db.execute(
            """UPDATE active_bindings SET admin_status = 'up', port_status = 'up', quarantined = ?,
               anomaly_flag = ?, anomaly_reason = NULL, last_seen = ? WHERE switch_id = ? AND switch_port = ?""",
            (self._bool_val(False), self._bool_val(False), now, switch_id, switch_port),
        )
        self.log_audit(
            "rogue_unblock",
            operator,
            f"{switch_id}:{switch_port}",
            f"管理員 {operator} 解除埠位隔離並恢復連線",
            "info",
        )
        return res

    def analyze_device_impact(self, device_id: str) -> dict[str, Any]:
        """根因分析與影響評估 (RCA / Blast Radius)：計算指定設備故障時受影響的下游設備、AP、伺服器、座位與部門。"""
        all_devs = self.db.fetch_all("SELECT * FROM network_devices")
        by_id = {d["switch_id"]: d for d in all_devs}
        if device_id not in by_id:
            raise ValueError(f"找不到設備 {device_id}")

        children_map: dict[str, list[dict[str, Any]]] = {}
        for d in all_devs:
            p = d.get("parent_device_id")
            if p:
                children_map.setdefault(p, []).append(d)

        # BFS 找出整個故障影響子樹
        impacted_ids: list[str] = []
        queue: deque[str] = deque([device_id])
        seen = {device_id}
        while queue:
            cur = queue.popleft()
            impacted_ids.append(cur)
            for child in children_map.get(cur, []):
                cid = child["switch_id"]
                if cid not in seen:
                    seen.add(cid)
                    queue.append(cid)

        impacted_devices = [by_id[i] for i in impacted_ids]
        impacted_switches = [d for d in impacted_devices if d["device_role"] in ("core_switch", "access_switch")]
        impacted_aps = [d for d in impacted_devices if d["device_role"] == "wireless_ap"]
        impacted_servers = [d for d in impacted_devices if d["device_role"] == "server"]

        # 查詢受影響的所有座位與員工
        placeholders = ", ".join("?" for _ in impacted_ids)
        seat_rows = self.db.fetch_all(
            f"""
            SELECT s.seat_id, s.floor, s.zone, p.switch_id, p.switch_port, e.name AS emp_name, e.dept, e.ext_number
            FROM seats s
            JOIN patch_panels p ON p.jack_id = s.jack_id
            LEFT JOIN employees e ON e.seat_id = s.seat_id
            WHERE p.switch_id IN ({placeholders})
            ORDER BY s.floor, s.seat_id
            """,
            tuple(impacted_ids),
        )

        dept_counts: dict[str, int] = {}
        floor_counts: dict[str, int] = {}
        affected_employees = 0
        for r in seat_rows:
            floor_counts[r["floor"]] = floor_counts.get(r["floor"], 0) + 1
            if r.get("emp_name"):
                affected_employees += 1
                dept = r.get("dept") or "未分類"
                dept_counts[dept] = dept_counts.get(dept, 0) + 1

        wireless_clients = sum(int(ap.get("connected_clients") or 0) for ap in impacted_aps)
        root_dev = by_id[device_id]

        # 嚴重度分級
        if root_dev["device_role"] in ("firewall", "core_switch"):
            severity = "critical"
            recommendation = (
                "此為核心骨幹節點，故障將造成全區連線中斷！建議立即檢查主機房雙電源模組、LACP 光纖模組 (SFP+) 與備援切換狀態。"
            )
        elif root_dev["device_role"] == "access_switch":
            recommendation = (
                f"將造成 {root_dev['floor']} 區域有線座位與無線基地台中斷。請優先檢查 {root_dev['idf_room']} 機櫃電源與上行光纖鏈路。"
            )
            severity = "high"
        else:
            severity = "medium"
            recommendation = f"單一 {root_dev['device_role']} 節點影響範圍有限，可遠端檢查上層交換器 {root_dev.get('parent_device_id')} 埠位 {root_dev.get('parent_port')}。"

        return {
            "root_device": {
                "switch_id": root_dev["switch_id"],
                "model": root_dev["model"],
                "device_role": root_dev["device_role"],
                "floor": root_dev["floor"],
                "idf_room": root_dev["idf_room"],
                "rack_name": root_dev["rack_name"],
                "device_status": root_dev["device_status"],
            },
            "severity": severity,
            "recommendation": recommendation,
            "summary": {
                "impacted_devices_count": len(impacted_devices),
                "impacted_switches_count": len(impacted_switches),
                "impacted_aps_count": len(impacted_aps),
                "impacted_servers_count": len(impacted_servers),
                "impacted_seats_count": len(seat_rows),
                "impacted_employees_count": affected_employees,
                "impacted_wireless_clients": wireless_clients,
                "floors_affected": sorted(floor_counts.keys()),
            },
            "by_department": [{"dept": k, "employees": v} for k, v in sorted(dept_counts.items(), key=lambda x: -x[1])],
            "by_floor": [{"floor": k, "seats": v} for k, v in sorted(floor_counts.items())],
            "impacted_device_ids": impacted_ids,
            "impacted_seat_ids": [r["seat_id"] for r in seat_rows],
            "impacted_servers": [{"id": s["switch_id"], "os": s["os_version"], "floor": s["floor"]} for s in impacted_servers],
            "impacted_aps": [{"id": a["switch_id"], "floor": a["floor"], "clients": a["connected_clients"]} for a in impacted_aps],
        }

    @staticmethod
    def _strip_ansi(text: str) -> str:
        return re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]|\r", "", text or "")

    @classmethod
    def _run_ap_ssh_commands(
        cls,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        commands: list[str],
        timeout: float = 10.0,
    ) -> str:
        """獨立 SSH 登入單台無線 AP，以互動式 Shell 逐行下達 CLI 並回傳完整終端輸出。"""
        import paramiko

        def _recv_until_prompt(chan: Any, max_wait: float = 3.5, idle_after_data: float = 0.55) -> str:
            buf = ""
            deadline = time.monotonic() + max_wait
            last_data = time.monotonic()
            while time.monotonic() < deadline:
                if chan.recv_ready():
                    chunk = chan.recv(4096).decode("utf-8", errors="ignore")
                    if chunk:
                        buf += chunk
                        last_data = time.monotonic()
                        clean = cls._strip_ansi(buf)
                        tail = clean.rstrip()
                        if "--More--" in tail or "-- More --" in tail:
                            chan.send(" ")
                            continue
                        if re.search(r"([#>]\s*|\bPassword:\s*|\bUser:\s*|\bUsername:\s*)$", tail, re.I):
                            # 等極短時間確保沒有殘留字元
                            time.sleep(0.15)
                            while chan.recv_ready():
                                buf += chan.recv(4096).decode("utf-8", errors="ignore")
                            break
                else:
                    if buf and (time.monotonic() - last_data) >= idle_after_data:
                        break
                    time.sleep(0.08)
            return cls._strip_ansi(buf)

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=host,
                port=port,
                username=username,
                password=password,
                timeout=timeout,
                auth_timeout=timeout,
                banner_timeout=timeout,
                look_for_keys=False,
                allow_agent=False,
            )
            chan = client.invoke_shell(term="vt100", width=160, height=48)
            chan.settimeout(timeout)

            transcript: list[str] = []
            banner = _recv_until_prompt(chan, max_wait=4.0, idle_after_data=0.7)
            if banner.strip():
                transcript.append(banner.strip())

            # 少數 AP 會在 shell 內再次詢問帳號或密碼
            if re.search(r"(User|Username):\s*$", banner.rstrip(), re.I):
                chan.send(f"{username}\n")
                out_u = _recv_until_prompt(chan, max_wait=3.0)
                if out_u.strip():
                    transcript.append(out_u.strip())
                banner = out_u
            if re.search(r"Password:\s*$", banner.rstrip(), re.I):
                chan.send(f"{password}\n")
                out_p = _recv_until_prompt(chan, max_wait=3.0)
                if out_p.strip():
                    transcript.append(out_p.strip())
                banner = out_p

            # 若停在非特權模式 (>) 嘗試進入特權模式
            if banner.rstrip().endswith(">"):
                chan.send("enable\n")
                out_en = _recv_until_prompt(chan, max_wait=2.5)
                if re.search(r"Password:\s*$", out_en.rstrip(), re.I):
                    chan.send(f"{password}\n")
                    out_en += _recv_until_prompt(chan, max_wait=2.5)
                if out_en.strip():
                    transcript.append(out_en.strip())

            for cmd in commands:
                cmd_clean = cmd.strip()
                if not cmd_clean:
                    continue
                chan.send(f"{cmd_clean}\n")
                out = _recv_until_prompt(chan, max_wait=4.5, idle_after_data=0.65)
                if out.strip():
                    transcript.append(out.strip())

            try:
                chan.send("exit\n")
                time.sleep(0.15)
            except Exception:
                pass
            return "\n".join(transcript).strip()
        finally:
            try:
                client.close()
            except Exception:
                pass

    @staticmethod
    def _has_cli_error(output: str) -> str | None:
        """檢查 AP CLI 回傳內容是否含語法錯誤或權限/角色限制。"""
        low = (output or "").lower()
        patterns = (
            ("invalid input", "AP 拒絕指令（Invalid input，此韌體版本可能不支援該語法）"),
            ("incomplete command", "AP 指令不完整（Incomplete command）"),
            ("unknown command", "AP 不支援此指令（Unknown command）"),
            ("must be run on", "此設定指令需在 Virtual Controller 主機上執行"),
            ("only allowed on", "此設定指令僅允許於 Virtual Controller 上執行"),
            ("not allowed on", "此單台成員 AP 不允許執行該設定模式指令"),
            ("command cannot be executed", "此單台 AP 無法執行該指令"),
            ("permission denied", "帳號權限不足（Permission denied）"),
        )
        for key, msg in patterns:
            if key in low:
                return msg
        return None

    def set_ap_led_mode(
        self,
        ap_id: str,
        mode: str,
        operator: str = "it-admin",
        *,
        host: str | None = None,
        port: int = 22,
        username: str | None = None,
        password: str | None = None,
    ) -> dict[str, Any]:
        """獨立 SSH 登入單台無線 AP 切換 LED 燈模式（blink 閃爍定位 / normal 正常亮燈 / off 關燈模式）。"""
        norm_mode = mode.strip().lower()
        if norm_mode not in ("normal", "blink", "off"):
            raise ValueError("LED 模式僅支援 normal（正常）、blink（閃爍定位）、off（關閉 LED）")

        ap = self.db.fetch_one(
            "SELECT switch_id, hostname, mgmt_ip, model, floor, parent_device_id, parent_port, led_mode "
            "FROM network_devices WHERE switch_id = ? AND device_role = 'wireless_ap'",
            (ap_id,),
        )
        if not ap:
            raise ValueError(f"找不到無線 AP {ap_id}")

        target_ip = self._safe_ipv4(host) if host and self._safe_ipv4(host) != "0.0.0.0" else str(ap["mgmt_ip"])
        if host and self._safe_ipv4(host) != "0.0.0.0" and target_ip != str(ap["mgmt_ip"]):
            self.db.execute("UPDATE network_devices SET mgmt_ip = ? WHERE switch_id = ?", (target_ip, ap_id))

        prev_mode = (ap.get("led_mode") or "normal").lower()
        if norm_mode == "blink":
            cli_cmds = ["ap-leds blink"]
            label = "閃爍定位 (Locate Blink)"
            preview = [
                f"# 獨立 SSH 登入單台 AP ({ap_id} / {target_ip}:{port})",
                f"ssh {username or settings.ap_ssh_username or 'admin'}@{target_ip}",
                "ap-leds blink",
            ]
        elif norm_mode == "off":
            cli_cmds = ["configure terminal", "led-off", "end", "commit apply"]
            label = "關閉 LED（暗燈模式）"
            preview = [
                f"# 獨立 SSH 登入單台 AP ({ap_id} / {target_ip}:{port}) — Instant AP 關閉 LED",
                f"ssh {username or settings.ap_ssh_username or 'admin'}@{target_ip}",
                "configure terminal",
                "  led-off",
                "end",
                "commit apply",
            ]
        else:
            cli_cmds = ["ap-leds normal"]
            if prev_mode == "off":
                cli_cmds = ["configure terminal", "no led-off", "end", "commit apply", "ap-leds normal"]
            label = "正常亮燈 (Normal)"
            preview = [
                f"# 獨立 SSH 登入單台 AP ({ap_id} / {target_ip}:{port}) — 恢復正常亮燈",
                f"ssh {username or settings.ap_ssh_username or 'admin'}@{target_ip}",
                "ap-leds normal",
                "! 若先前曾關閉 LED，請一併執行：configure terminal -> no led-off -> end -> commit apply",
            ]

        ssh_user = (username or "").strip() or settings.ap_ssh_username.strip()
        ssh_pass = password if (password is not None and password != "") else settings.ap_ssh_password

        remote_executed = False
        needs_credentials = False
        ssh_output = ""
        error_detail: str | None = None
        remote_note = ""

        if settings.is_mock:
            remote_executed = True
            remote_note = "模擬模式已切換 LED 狀態"
            ssh_output = f"{ap_id}# " + f"\n{ap_id}# ".join(cli_cmds) + "\n[模擬模式執行成功]"
        elif target_ip in ("0.0.0.0", ""):
            needs_credentials = True
            error_detail = "此 AP 尚未取得有效管理 IP（目前為 0.0.0.0），請在「單台登入」視窗填入該 AP 的實際 IP 後執行。"
            remote_note = error_detail
        elif not ssh_user or not ssh_pass:
            needs_credentials = True
            error_detail = "需輸入單台 AP 的 SSH 登入帳號與密碼（或在 .env 設定 AP_SSH_USERNAME / AP_SSH_PASSWORD）才能遠端控制實體燈號。"
            remote_note = error_detail
        else:
            try:
                ssh_output = self._run_ap_ssh_commands(
                    host=target_ip,
                    port=port,
                    username=ssh_user,
                    password=ssh_pass,
                    commands=cli_cmds,
                )
                cli_err = self._has_cli_error(ssh_output)
                # 若 Instant 的 led-off 不支援（例如其他韌體），自動改試 led-operating-mode off
                if cli_err and norm_mode == "off" and "invalid input" in ssh_output.lower():
                    fallback_cmds = ["configure terminal", "led-operating-mode off", "end", "commit apply"]
                    fb_out = self._run_ap_ssh_commands(
                        host=target_ip,
                        port=port,
                        username=ssh_user,
                        password=ssh_pass,
                        commands=fallback_cmds,
                    )
                    ssh_output = f"{ssh_output}\n--- Fallback CLI ---\n{fb_out}"
                    cli_err = self._has_cli_error(fb_out)

                if cli_err:
                    error_detail = cli_err
                    remote_note = f"已連上 {target_ip}，但 AP 回報錯誤：{cli_err}（請展開下方真實終端輸出確認）"
                else:
                    remote_executed = True
                    remote_note = f"已獨立 SSH 登入 {target_ip}:{port} 並套用至實體 AP"
            except Exception as exc:
                err_txt = str(exc)
                if "authentication" in err_txt.lower():
                    needs_credentials = True
                    error_detail = f"SSH 帳密驗證失敗 ({target_ip}:{port})：{err_txt}"
                elif "timed out" in err_txt.lower() or "refused" in err_txt.lower() or "unreachable" in err_txt.lower():
                    error_detail = f"無法連線至 AP {target_ip}:{port}（請確認 AP WebUI 已開啟 System > Terminal access SSH 且網路可達）：{err_txt}"
                else:
                    error_detail = f"遠端 SSH 執行失敗 ({target_ip}:{port})：{err_txt}"
                remote_note = error_detail

        # 僅在實際成功（或模擬模式）時更新資料庫 LED 狀態，避免假成功誤導維運人員
        if remote_executed:
            self.db.execute("UPDATE network_devices SET led_mode = ? WHERE switch_id = ?", (norm_mode, ap_id))
            self.record_history(
                "ap_led_change",
                f"無線 AP {ap_id} ({target_ip}) LED 模式由 {prev_mode} 切換為 {norm_mode}（{label}）",
                switch_id=ap.get("parent_device_id"),
                switch_port=ap.get("parent_port"),
                ip_address=target_ip,
                old_value=prev_mode,
                new_value=norm_mode,
            )
        self.log_audit(
            "ap_led_control",
            operator,
            ap_id,
            f"單台 AP {ap_id} ({target_ip}) LED → {label}（{remote_note}）",
            "info" if remote_executed else "warning",
        )
        return {
            "status": "success" if remote_executed else "error",
            "ap_id": ap_id,
            "mgmt_ip": target_ip,
            "led_mode": norm_mode if remote_executed else prev_mode,
            "requested_mode": norm_mode,
            "remote_executed": remote_executed,
            "needs_credentials": needs_credentials,
            "error_detail": error_detail,
            "ssh_output": ssh_output,
            "message": f"AP {ap_id} ({target_ip})【{label}】— {remote_note}",
            "commands_preview": preview,
        }

    def exec_ap_ssh_commands(
        self,
        ap_id: str,
        commands: list[str],
        operator: str = "it-admin",
        *,
        host: str | None = None,
        port: int = 22,
        username: str | None = None,
        password: str | None = None,
    ) -> dict[str, Any]:
        """獨立 SSH 登入單台 AP 並執行自訂 CLI 指令（例如 ap-leds blink / show summary / show clients）。"""
        ap = self.db.fetch_one(
            "SELECT switch_id, mgmt_ip, parent_device_id, parent_port, led_mode "
            "FROM network_devices WHERE switch_id = ? AND device_role = 'wireless_ap'",
            (ap_id,),
        )
        if not ap:
            raise ValueError(f"找不到無線 AP {ap_id}")

        clean_cmds = [c.strip() for c in commands if c and c.strip()]
        if not clean_cmds:
            raise ValueError("請輸入至少一行 CLI 指令")

        target_ip = self._safe_ipv4(host) if host and self._safe_ipv4(host) != "0.0.0.0" else str(ap["mgmt_ip"])
        if host and self._safe_ipv4(host) != "0.0.0.0" and target_ip != str(ap["mgmt_ip"]):
            self.db.execute("UPDATE network_devices SET mgmt_ip = ? WHERE switch_id = ?", (target_ip, ap_id))

        ssh_user = (username or "").strip() or settings.ap_ssh_username.strip()
        ssh_pass = password if (password is not None and password != "") else settings.ap_ssh_password

        if settings.is_mock:
            out = f"{ap_id}# " + f"\n{ap_id}# ".join(clean_cmds) + "\n[模擬模式執行完成]"
            return {
                "status": "success",
                "ap_id": ap_id,
                "mgmt_ip": target_ip,
                "remote_executed": True,
                "ssh_output": out,
                "message": f"[模擬模式] 已於 {ap_id} ({target_ip}) 執行 {len(clean_cmds)} 行指令",
            }

        if target_ip in ("0.0.0.0", ""):
            raise ValueError("請先輸入此 AP 的實際管理 IP 位址")
        if not ssh_user or not ssh_pass:
            raise ValueError("請輸入登入此單台 AP 的 SSH 帳號與密碼")

        try:
            ssh_output = self._run_ap_ssh_commands(
                host=target_ip,
                port=port,
                username=ssh_user,
                password=ssh_pass,
                commands=clean_cmds,
            )
            cli_err = self._has_cli_error(ssh_output)
            # 若使用者透過自訂指令切換了 ap-leds / led-off，同步更新資料庫狀態
            joined_low = " ".join(clean_cmds).lower()
            if not cli_err:
                if "ap-leds blink" in joined_low:
                    self.db.execute("UPDATE network_devices SET led_mode = 'blink' WHERE switch_id = ?", (ap_id,))
                elif "ap-leds normal" in joined_low or "no led-off" in joined_low:
                    self.db.execute("UPDATE network_devices SET led_mode = 'normal' WHERE switch_id = ?", (ap_id,))
                elif "led-off" in joined_low:
                    self.db.execute("UPDATE network_devices SET led_mode = 'off' WHERE switch_id = ?", (ap_id,))
            self.log_audit(
                "ap_ssh_exec",
                operator,
                ap_id,
                f"獨立 SSH 登入 AP {ap_id} ({target_ip}:{port}) 執行指令：{' ; '.join(clean_cmds[:4])}",
                "warning" if cli_err else "info",
            )
            return {
                "status": "error" if cli_err else "success",
                "ap_id": ap_id,
                "mgmt_ip": target_ip,
                "remote_executed": not bool(cli_err),
                "error_detail": cli_err,
                "ssh_output": ssh_output,
                "message": f"AP {ap_id} ({target_ip}) " + (f"回報：{cli_err}" if cli_err else f"已執行 {len(clean_cmds)} 行指令"),
            }
        except Exception as exc:
            self.log_audit("ap_ssh_exec", operator, ap_id, f"獨立 SSH 登入 AP {ap_id} ({target_ip}:{port}) 失敗：{exc}", "warning")
            return {
                "status": "error",
                "ap_id": ap_id,
                "mgmt_ip": target_ip,
                "remote_executed": False,
                "error_detail": str(exc),
                "ssh_output": "",
                "message": f"SSH 連線失敗 ({target_ip}:{port})：{exc}",
            }

    @staticmethod
    def _clean_ap_id(raw_name: str, switch_id: str, switch_port: str) -> str:
        """清理 LLDP 鄰居名稱為乾淨唯一的 AP ID（移除括號附註與過長空白）。"""
        cleaned = re.sub(r"\s*\(.*?\)\s*", "", str(raw_name or "")).strip()
        cleaned = re.sub(r"\s+", "-", cleaned)
        if not cleaned or cleaned.lower() in ("unknown", "none", "null"):
            tail = switch_port.split("/")[-1]
            cleaned = f"AP-{switch_id}-{tail}"
        return cleaned[:40]

    @staticmethod
    def _safe_ipv4(val: Any) -> str:
        s = str(val or "").strip().split("/")[0]
        if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", s):
            return s
        return "0.0.0.0"

    def _upsert_discovered_ap(
        self,
        *,
        raw_name: str,
        ap_ip: Any,
        ap_model: str,
        speed_mbps: str,
        floor: str | None,
        parent_switch_id: str,
        parent_port: str,
        vlan_val: int | None,
        mac_norm: str | None,
        is_up: bool,
        now: str,
    ) -> str:
        ap_id = self._clean_ap_id(raw_name, parent_switch_id, parent_port)
        safe_ip = self._safe_ipv4(ap_ip)
        status_str = "up" if is_up else "down"
        sql_pg = """INSERT INTO network_devices (
            switch_id, hostname, mgmt_ip, vendor, model, os_version,
            port_count, uplink_count, port_speed_spec, poe_capable, device_role,
            floor, idf_room, rack_name, rack_unit,
            parent_device_id, uplink_port, parent_port, device_status,
            ap_vlan, ap_mac, led_mode, created_at
        ) VALUES (?, ?, ?, 'Wireless AP', ?, 'AP OS', 1, 0, ?, ?, 'wireless_ap', ?, ?, 'Ceiling Mount', '—', ?, 'eth0', ?, ?, ?, ?, 'normal', ?)
        ON CONFLICT (switch_id) DO UPDATE SET
            mgmt_ip = CASE WHEN EXCLUDED.mgmt_ip::text <> '0.0.0.0' THEN EXCLUDED.mgmt_ip ELSE network_devices.mgmt_ip END,
            model = COALESCE(NULLIF(EXCLUDED.model, 'Wireless AP (LLDP)'), network_devices.model),
            floor = COALESCE(EXCLUDED.floor, network_devices.floor),
            parent_device_id = EXCLUDED.parent_device_id,
            parent_port = EXCLUDED.parent_port,
            device_status = EXCLUDED.device_status,
            ap_vlan = COALESCE(EXCLUDED.ap_vlan, network_devices.ap_vlan),
            ap_mac = COALESCE(EXCLUDED.ap_mac, network_devices.ap_mac)"""
        sql_sqlite = sql_pg.replace("EXCLUDED.mgmt_ip::text", "EXCLUDED.mgmt_ip")
        self.db.execute(
            sql_pg if self.db.is_postgres else sql_sqlite,
            (
                ap_id,
                f"{ap_id.lower()}.local",
                safe_ip,
                ap_model or "Wireless AP (LLDP)",
                speed_mbps or "1000M",
                self._bool_val(False),
                floor,
                f"{floor or 'Office'} Ceiling",
                parent_switch_id,
                parent_port,
                status_str,
                vlan_val,
                mac_norm,
                now,
            ),
        )
        return ap_id

    def sync_aps_from_switch_bindings(self, now: str | None = None) -> int:
        """檢視所有交換器埠位之 active_bindings，凡偵測為無線 AP 的埠位即自動同步至 network_devices (wireless_ap)。"""
        now_ts = now or _now_iso()
        devs = self.db.fetch_all("SELECT switch_id, hostname, device_role, floor FROM network_devices")
        dev_by_id = {d["switch_id"]: d for d in devs}
        non_ap_names = {
            d["switch_id"].lower()
            for d in devs
            if d.get("device_role") != "wireless_ap"
        } | {
            str(d.get("hostname") or "").split(".")[0].lower()
            for d in devs
            if d.get("device_role") != "wireless_ap" and d.get("hostname")
        }

        bindings = self.db.fetch_all("SELECT * FROM active_bindings")
        synced = 0
        for b in bindings:
            neighbor = str(b.get("lldp_neighbor") or "").strip()
            dhcp_host = str(b.get("dhcp_hostname") or "").strip()
            lldp_type = str(b.get("lldp_device_type") or "").strip()
            port_role = str(b.get("port_role") or "").strip().lower()

            # 避免將既有非 AP 設備（交換器、防火牆、伺服器）誤歸類為 AP
            neigh_key = neighbor.split("(")[0].strip().split(".")[0].lower()
            if neigh_key and neigh_key in non_ap_names:
                continue

            is_ap = (
                port_role == "ap"
                or lldp_type.lower() == "wireless ap"
                or is_wireless_ap_candidate(neighbor=neighbor, sys_desc=dhcp_host, lldp_type=lldp_type)
            )
            if not is_ap:
                continue

            sw = dev_by_id.get(b["switch_id"]) or {}
            # 確保該交換器埠位在面板上標記為 AP 埠
            if port_role != "ap" or lldp_type != "Wireless AP":
                self.db.execute(
                    "UPDATE active_bindings SET port_role = 'ap', lldp_device_type = 'Wireless AP' "
                    "WHERE switch_id = ? AND switch_port = ?",
                    (b["switch_id"], b["switch_port"]),
                )

            raw_name = neighbor or dhcp_host or f"AP-{b['switch_id']}-{str(b['switch_port']).split('/')[-1]}"
            self._upsert_discovered_ap(
                raw_name=raw_name,
                ap_ip=b.get("ip_address") or "0.0.0.0",
                ap_model="Wireless AP (LLDP)",
                speed_mbps=str(b.get("speed_mbps") or "1000M"),
                floor=sw.get("floor"),
                parent_switch_id=b["switch_id"],
                parent_port=b["switch_port"],
                vlan_val=b.get("vlan"),
                mac_norm=str(b["mac_address"]) if b.get("mac_address") else None,
                is_up=(b.get("port_status") == "up"),
                now=now_ts,
            )
            synced += 1
        return synced

    def sync_switch_parents_from_lldp(self) -> int:
        """依據交換器埠位上的 LLDP 鄰居名稱/IP，自動建立設備間的實體上下游連線關係（防循環）。"""
        rank_map = {"firewall": 0, "core_switch": 1, "access_switch": 2, "server": 3, "wireless_ap": 4}
        devs = self.db.fetch_all("SELECT switch_id, hostname, mgmt_ip, device_role, parent_device_id FROM network_devices")
        dev_by_id = {d["switch_id"]: d for d in devs}
        lookup: dict[str, str] = {}
        for d in devs:
            sid = d["switch_id"]
            lookup[sid.lower()] = sid
            if d.get("hostname"):
                h = str(d["hostname"]).strip().lower()
                lookup[h] = sid
                lookup[h.split(".")[0]] = sid
            if d.get("mgmt_ip") and str(d["mgmt_ip"]) != "0.0.0.0":
                lookup[str(d["mgmt_ip"]).strip()] = sid

        parent_of: dict[str, str | None] = {
            d["switch_id"]: (d["parent_device_id"] if d.get("parent_device_id") in dev_by_id else None)
            for d in devs
        }

        def _would_cycle(child_id: str, new_parent: str) -> bool:
            cur: str | None = new_parent
            seen: set[str] = {child_id}
            while cur:
                if cur in seen:
                    return True
                seen.add(cur)
                cur = parent_of.get(cur)
            return False

        bindings = self.db.fetch_all(
            "SELECT switch_id, switch_port, lldp_neighbor, lldp_remote_port, ip_address, port_role, tagged_vlans FROM active_bindings "
            "WHERE lldp_neighbor IS NOT NULL OR ip_address IS NOT NULL"
        )
        linked = 0
        for b in bindings:
            sw_id = b["switch_id"]
            if sw_id not in dev_by_id:
                continue
            neigh_raw = str(b.get("lldp_neighbor") or "").split("(")[0].strip().lower()
            ip_raw = str(b.get("ip_address") or "").strip()
            peer_id = (
                lookup.get(neigh_raw)
                or lookup.get(neigh_raw.split(".")[0])
                or lookup.get(ip_raw)
            )
            if not peer_id or peer_id == sw_id:
                continue

            sw_role = dev_by_id[sw_id]["device_role"]
            peer_role = dev_by_id[peer_id]["device_role"]
            sw_rank = rank_map.get(sw_role, 5)
            peer_rank = rank_map.get(peer_role, 5)
            rem_port = str(b.get("lldp_remote_port") or "").strip() or None
            multi_vlan = len([v for v in str(b.get("tagged_vlans") or "").split(",") if v.strip()]) >= 2

            # 自動標記交換器互連埠位角色為 uplink（連往較高層 Core/FW）或 trunk（同層跨交換器/多 VLAN）
            if sw_role in ("core_switch", "access_switch") and peer_role in ("firewall", "core_switch", "access_switch"):
                desired_port_role = "uplink" if peer_rank < sw_rank else ("trunk" if (multi_vlan or peer_rank == sw_rank) else "uplink")
                if b.get("port_role") not in ("uplink", "trunk"):
                    self.db.execute(
                        "UPDATE active_bindings SET port_role = ? WHERE switch_id = ? AND switch_port = ?",
                        (desired_port_role, sw_id, b["switch_port"]),
                    )

            # 階層較高者作為父節點（Firewall -> Core -> Access -> Server/AP）
            if sw_rank < peer_rank:
                if not parent_of.get(peer_id) and not _would_cycle(peer_id, sw_id):
                    self.db.execute(
                        "UPDATE network_devices SET parent_device_id = ?, parent_port = COALESCE(parent_port, ?), uplink_port = COALESCE(uplink_port, ?) WHERE switch_id = ?",
                        (sw_id, b["switch_port"], rem_port, peer_id),
                    )
                    parent_of[peer_id] = sw_id
                    linked += 1
            elif peer_rank < sw_rank:
                if not parent_of.get(sw_id) and not _would_cycle(sw_id, peer_id):
                    self.db.execute(
                        "UPDATE network_devices SET parent_device_id = ?, uplink_port = COALESCE(uplink_port, ?), parent_port = COALESCE(parent_port, ?) WHERE switch_id = ?",
                        (peer_id, b["switch_port"], rem_port, sw_id),
                    )
                    parent_of[sw_id] = peer_id
                    linked += 1
            else:
                # 同階層串接（例如 Access Switch 串聯）：將無父節點者接到已有父節點或 ID 較小者
                if parent_of.get(sw_id) and not parent_of.get(peer_id) and not _would_cycle(peer_id, sw_id):
                    self.db.execute(
                        "UPDATE network_devices SET parent_device_id = ?, parent_port = COALESCE(parent_port, ?), uplink_port = COALESCE(uplink_port, ?) WHERE switch_id = ?",
                        (sw_id, b["switch_port"], rem_port, peer_id),
                    )
                    parent_of[peer_id] = sw_id
                    linked += 1
                elif not parent_of.get(sw_id) and not parent_of.get(peer_id) and sw_id < peer_id and not _would_cycle(peer_id, sw_id):
                    self.db.execute(
                        "UPDATE network_devices SET parent_device_id = ?, parent_port = COALESCE(parent_port, ?), uplink_port = COALESCE(uplink_port, ?) WHERE switch_id = ?",
                        (sw_id, b["switch_port"], rem_port, peer_id),
                    )
                    parent_of[peer_id] = sw_id
                    linked += 1
        return linked

    def sync_lldp_topology(self, operator: str = "it-admin") -> dict[str, Any]:
        """透過 SNMP LLDP 與 SSH `show lldp neighbor-info` / `show lldp neighbors` 同步所有交換器與 AP 連線拓撲。"""
        now = _now_iso()
        ssh_updated = 0
        ssh_errors: list[str] = []

        if not settings.is_mock and settings.switch_ssh_username and settings.switch_ssh_password:
            switches = self.db.fetch_all(
                "SELECT * FROM network_devices WHERE device_role IN ('core_switch', 'access_switch') ORDER BY switch_id"
            )
            inv = {s["switch_id"]: dict(s) for s in switches}
            ssh_col = NetmikoSwitchCollector(inv)
            for sw in switches:
                sid = sw["switch_id"]
                try:
                    rows = ssh_col.collect_lldp_neighbors(sid)
                    for r in rows:
                        loc_p = r["local_port"]
                        neigh = r["neighbor"]
                        rem_p = r.get("remote_port") or None
                        is_ap = is_wireless_ap_candidate(neighbor=neigh)
                        dev_type = "Wireless AP" if is_ap else "Switch"
                        role_val = "ap" if is_ap else "trunk"
                        self.db.execute(
                            """INSERT INTO active_bindings (
                                switch_id, switch_port, port_role, admin_status, port_status,
                                lldp_device_type, lldp_neighbor, lldp_remote_port, last_seen
                            ) VALUES (?, ?, ?, 'up', 'up', ?, ?, ?, ?)
                            ON CONFLICT (switch_id, switch_port) DO UPDATE SET
                                port_role = CASE WHEN EXCLUDED.port_role = 'ap' THEN 'ap' ELSE active_bindings.port_role END,
                                lldp_device_type = COALESCE(EXCLUDED.lldp_device_type, active_bindings.lldp_device_type),
                                lldp_neighbor = EXCLUDED.lldp_neighbor,
                                lldp_remote_port = COALESCE(EXCLUDED.lldp_remote_port, active_bindings.lldp_remote_port),
                                last_seen = EXCLUDED.last_seen""",
                            (sid, loc_p, role_val, dev_type, neigh, rem_p, now),
                        )
                        ssh_updated += 1
                except Exception as exc:
                    ssh_errors.append(f"{sid}: {exc}")

        synced_aps = self.sync_aps_from_switch_bindings(now=now)
        linked_sw = self.sync_switch_parents_from_lldp()
        msg = (
            f"LLDP 拓撲同步完成：已同步 {synced_aps} 顆無線 AP、{linked_sw} 條交換器連線"
            + (f"（SSH `show lldp nei` 擷取 {ssh_updated} 筆鄰居）" if ssh_updated else "")
        )
        self.log_audit("lldp_sync", operator, "TOPOLOGY", msg, "warning" if ssh_errors else "info")
        return {
            "status": "ok",
            "ssh_lldp_neighbors": ssh_updated,
            "synced_aps": synced_aps,
            "linked_switches": linked_sw,
            "errors": ssh_errors,
            "message": msg,
        }



