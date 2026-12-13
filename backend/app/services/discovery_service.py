"""核心探索與維運服務：串聯 Aruba CX 8100 (Core 24P 10G) 與 Aruba CX 6100 (Access 48P) 之即時狀態。"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..collectors.aruba_aoscx_collector import Aruba8100CoreArpCollector
from ..collectors.base import ArpDhcpCollector, SwitchCollector
from ..collectors.dhcp_firewall_collector import PaloAltoArpCollector, WindowsDhcpCollector
from ..collectors.mock_collector import MockArpDhcpCollector, MockSwitchCollector
from ..collectors.netmiko_collector import NetmikoSwitchCollector
from ..config import settings
from ..database import Database
from .webhook_alert import send_alert_webhook


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class DiscoveryService:
    """根據 DISCOVERY_MODE 自動切換 Mock 模擬或 Aruba AOS-CX 正式內網採集器。"""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.switch_collector, self.arp_collectors = self._build_collectors()

    def _build_collectors(self) -> tuple[SwitchCollector, list[ArpDhcpCollector]]:
        if settings.is_mock:
            return MockSwitchCollector(self.db), [MockArpDhcpCollector()]

        import yaml

        inv_file = Path(settings.inventory_path)
        raw = yaml.safe_load(inv_file.read_text(encoding="utf-8")) if inv_file.exists() else {}
        all_switches = (raw.get("core_switches", []) or []) + (raw.get("access_switches", []) or [])
        switch_inv = {item["switch_id"]: item for item in all_switches}

        arp_sources: list[ArpDhcpCollector] = []
        arp_cfg = raw.get("arp_and_dhcp_sources", {})
        if arp_cfg.get("aruba_8100_core_arp", {}).get("enabled"):
            core_id = arp_cfg["aruba_8100_core_arp"].get("switch_id")
            if core_id in switch_inv:
                arp_sources.append(Aruba8100CoreArpCollector(switch_inv[core_id]["mgmt_ip"]))
        if arp_cfg.get("palo_alto_firewall", {}).get("enabled"):
            pa = arp_cfg["palo_alto_firewall"]
            arp_sources.append(PaloAltoArpCollector(host=pa.get("host"), verify_ssl=pa.get("verify_ssl", False)))
        if arp_cfg.get("windows_dhcp", {}).get("enabled"):
            wd = arp_cfg["windows_dhcp"]
            arp_sources.append(WindowsDhcpCollector(scopes=wd.get("scopes")))
        return NetmikoSwitchCollector(switch_inv), arp_sources

    def run_full_scan(self, simulate_event: bool = False, operator: str = "scheduler") -> dict[str, Any]:
        """執行一輪全網探索：掃描 Aruba 8100 Core + Aruba 6100 Access 所有實體埠並比對核准 MAC。"""
        now = _now_iso()
        switches = self.db.fetch_all(
            "SELECT switch_id, hostname, vendor, device_role FROM network_devices WHERE device_role IN ('core_switch', 'access_switch') ORDER BY device_role, switch_id"
        )

        arp_map = {}
        for collector in self.arp_collectors:
            arp_map.update(collector.collect_arp_table())

        seat_rows = self.db.fetch_all(
            """
            SELECT s.seat_id, s.expected_mac, p.switch_id, p.switch_port, e.name AS emp_name
            FROM seats s
            JOIN patch_panels p ON p.jack_id = s.jack_id
            LEFT JOIN employees e ON e.seat_id = s.seat_id
            """
        )
        expected_by_port = {(r["switch_id"], r["switch_port"]): r for r in seat_rows}

        updated_ports = 0
        anomalies: list[dict[str, Any]] = []

        for sw in switches:
            sw_id = sw["switch_id"]
            if isinstance(self.switch_collector, MockSwitchCollector):
                ports = self.switch_collector.collect_ports(sw_id, simulate_event=simulate_event)
            else:
                ports = self.switch_collector.collect_ports(sw_id)

            for port in ports:
                mac_norm = port.mac_address.lower() if port.mac_address else None
                arp_rec = arp_map.get(mac_norm) if mac_norm else None
                ip_addr = arp_rec.ip_address if arp_rec else None

                seat_meta = expected_by_port.get((port.switch_id, port.switch_port))
                expected_mac = (
                    seat_meta["expected_mac"].lower()
                    if seat_meta and seat_meta["expected_mac"]
                    else None
                )

                anomaly_flag = False
                anomaly_reason: str | None = None

                if port.port_status == "up" and mac_norm and expected_mac and mac_norm != expected_mac:
                    anomaly_flag = True
                    anomaly_reason = f"MAC 與資產登錄 ({expected_mac}) 不符，偵測到未授權裝置 ({mac_norm})"
                    anomalies.append(
                        {
                            "seat_id": seat_meta["seat_id"],
                            "emp_name": seat_meta["emp_name"],
                            "switch_id": port.switch_id,
                            "switch_port": port.switch_port,
                            "mac_address": mac_norm,
                            "expected_mac": expected_mac,
                            "ip_address": ip_addr,
                        }
                    )
                elif port.port_status == "down" and seat_meta and seat_meta.get("emp_name"):
                    anomaly_reason = "Port Link Down（同仁外出或網路線鬆脫）"

                self.db.execute(
                    """
                    UPDATE active_bindings SET
                        mac_address = ?,
                        ip_address = ?,
                        vlan = ?,
                        port_status = ?,
                        speed_mbps = ?,
                        lldp_device_type = ?,
                        lldp_neighbor = ?,
                        poe_status = ?,
                        poe_watts = ?,
                        anomaly_flag = ?,
                        anomaly_reason = ?,
                        last_seen = ?
                    WHERE switch_id = ? AND switch_port = ?
                    """,
                    (
                        mac_norm,
                        ip_addr,
                        port.vlan,
                        port.port_status,
                        port.speed_mbps,
                        port.lldp_device_type,
                        port.lldp_neighbor,
                        port.poe_status,
                        port.poe_watts,
                        bool(anomaly_flag) if self.db.is_postgres else (1 if anomaly_flag else 0),
                        anomaly_reason,
                        now,
                        port.switch_id,
                        port.switch_port,
                    ),
                )
                updated_ports += 1

        mode_label = "模擬範例模式" if settings.is_mock else "Aruba AOS-CX 正式掃描"
        summary = f"[{mode_label}] 掃描完成：更新 {len(switches)} 台交換器（8100 Core + 6100 Access）共 {updated_ports} 個實體埠，偵測到 {len(anomalies)} 筆異常接入"
        self.db.execute(
            "INSERT INTO audit_logs (event_type, operator, target_ref, detail, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            ("scan", operator, "ALL", summary, "warning" if anomalies else "info", now),
        )

        for item in anomalies:
            send_alert_webhook(
                title=f"未授權裝置接入告警 ({item['seat_id']})",
                message=f"座位 {item['seat_id']} ({item['emp_name'] or '未分配'}) 於 {item['switch_id']} {item['switch_port']} 偵測到 MAC {item['mac_address']}",
                severity="warning",
                extra=item,
            )

        return {
            "mode": settings.discovery_mode,
            "scanned_switches": len(switches),
            "updated_ports": updated_ports,
            "anomalies_count": len(anomalies),
            "anomalies": anomalies,
            "scanned_at": now,
            "message": summary,
        }

    def bounce_poe(self, switch_id: str, switch_port: str, operator: str, reason: str | None) -> dict[str, Any]:
        dev = self.db.fetch_one("SELECT poe_capable, model FROM network_devices WHERE switch_id = ?", (switch_id,))
        if dev and not bool(dev["poe_capable"]):
            raise ValueError(f"設備 {switch_id} ({dev['model']}) 為 10G 核心交換器，不支援 PoE 供電重啟")
        result = self.switch_collector.bounce_poe(switch_id, switch_port)
        now = _now_iso()
        self.db.execute(
            "UPDATE active_bindings SET poe_status = 'delivering', last_seen = ? WHERE switch_id = ? AND switch_port = ?",
            (now, switch_id, switch_port),
        )
        self.db.execute(
            "INSERT INTO audit_logs (event_type, operator, target_ref, detail, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                "poe_bounce",
                operator,
                f"{switch_id}:{switch_port}",
                f"執行 PoE 供電重啟 ({reason or '話機重開'}) - {result['message']}",
                "info",
                now,
            ),
        )
        return result

    def change_vlan(self, switch_id: str, switch_port: str, vlan: int, operator: str, reason: str | None) -> dict[str, Any]:
        result = self.switch_collector.change_vlan(switch_id, switch_port, vlan)
        now = _now_iso()
        self.db.execute(
            "UPDATE active_bindings SET vlan = ?, last_seen = ? WHERE switch_id = ? AND switch_port = ?",
            (vlan, now, switch_id, switch_port),
        )
        self.db.execute(
            "INSERT INTO audit_logs (event_type, operator, target_ref, detail, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                "vlan_change",
                operator,
                f"{switch_id}:{switch_port}",
                f"切換 Port VLAN 至 {vlan} ({reason or 'IT 維運調整'}) - {result['message']}",
                "info",
                now,
            ),
        )
        return result
