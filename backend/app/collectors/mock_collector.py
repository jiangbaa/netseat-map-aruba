"""Mock 模擬採集器：模擬核心交換器、接入交換器、無線 AP 與終端埠位之輪詢與遠端控制。"""

from __future__ import annotations

import random
from typing import Any

from ..database import Database
from .base import ArpDhcpCollector, ArpLeaseRecord, PortTelemetry, SwitchCollector


class MockSwitchCollector(SwitchCollector):
    """以資料庫現有實體埠為基準，模擬輪詢與 Port Enable/Disable、PoE、VLAN 維運操作。"""

    def __init__(self, db: Database) -> None:
        self.db = db

    def collect_ports(self, switch_id: str, simulate_event: bool = False) -> list[PortTelemetry]:
        dev = self.db.fetch_one("SELECT device_status FROM network_devices WHERE switch_id = ?", (switch_id,))
        dev_down = bool(dev and dev["device_status"] == "down")

        rows = self.db.fetch_all(
            "SELECT * FROM active_bindings WHERE switch_id = ? ORDER BY switch_port",
            (switch_id,),
        )
        telemetry: list[PortTelemetry] = []
        for row in rows:
            admin_st = row.get("admin_status") or "up"
            p_status = "admin-down" if admin_st == "down" else ("down" if dev_down else row["port_status"])
            poe_watts = float(row["poe_watts"] or 0.0)
            if p_status == "up" and row["poe_status"] == "delivering" and poe_watts > 0:
                poe_watts = round(max(1.5, poe_watts + random.uniform(-0.2, 0.2)), 1)
            elif p_status != "up":
                poe_watts = 0.0

            rx_m = float(row.get("rx_mbps") or 0.0)
            tx_m = float(row.get("tx_mbps") or 0.0)
            util = float(row.get("utilization_pct") or 0.0)
            loss = float(row.get("packet_loss_pct") or 0.0)
            if p_status == "up":
                rx_m = round(max(0.2, rx_m + random.uniform(-1.5, 2.0)), 1)
                tx_m = round(max(0.1, tx_m + random.uniform(-1.0, 1.5)), 1)
                cap = 10000.0 if row["speed_mbps"] == "10G" else 1000.0
                util = round(min(98.0, ((rx_m + tx_m) / cap) * 100.0), 1)
            else:
                rx_m, tx_m, util = 0.0, 0.0, 0.0

            telemetry.append(
                PortTelemetry(
                    switch_id=row["switch_id"],
                    switch_port=row["switch_port"],
                    port_status=p_status,
                    admin_status=admin_st,
                    vlan=row["vlan"],
                    speed_mbps=row["speed_mbps"] if p_status == "up" else "auto",
                    mac_address=row["mac_address"] if p_status == "up" else None,
                    mac_vendor=row.get("mac_vendor"),
                    rx_mbps=rx_m,
                    tx_mbps=tx_m,
                    utilization_pct=util,
                    packet_loss_pct=loss,
                    crc_errors=int(row.get("crc_errors") or 0),
                    lldp_device_type=row["lldp_device_type"] if p_status == "up" else None,
                    lldp_neighbor=row["lldp_neighbor"] if p_status == "up" else None,
                    poe_status=row["poe_status"] if p_status == "up" else "off",
                    poe_watts=poe_watts,
                )
            )

        if simulate_event and not dev_down and switch_id.startswith("SW-ACC-"):
            toggle_ports = {
                "SW-ACC-A1": ("1/1/6", "02:00:5e:01:06:a1"),
                "SW-ACC-B1": ("1/1/4", "02:00:5e:02:04:a1"),
            }
            if switch_id in toggle_ports:
                t_port, t_mac = toggle_ports[switch_id]
                for item in telemetry:
                    if item.switch_port == t_port and item.admin_status == "up":
                        if item.port_status == "down":
                            item.port_status = "up"
                            item.speed_mbps = "1000M"
                            item.mac_address = t_mac
                            item.mac_vendor = "Workstation PC"
                            item.lldp_device_type = "IP Phone + PC"
                            item.lldp_neighbor = "IP-Phone (模擬恢復連線)"
                            item.poe_status = "delivering"
                            item.poe_watts = 5.2
                            item.rx_mbps = 18.4
                            item.tx_mbps = 7.6
                            item.utilization_pct = 2.6
                        else:
                            item.port_status = "down"
                            item.speed_mbps = "auto"
                            item.mac_address = None
                            item.lldp_device_type = None
                            item.lldp_neighbor = None
                            item.poe_status = "searching"
                            item.poe_watts = 0.0
                            item.rx_mbps = 0.0
                            item.tx_mbps = 0.0
                            item.utilization_pct = 0.0
                        break
        return telemetry

    def bounce_poe(self, switch_id: str, switch_port: str) -> dict[str, Any]:
        return {
            "mode": "mock",
            "switch_id": switch_id,
            "switch_port": switch_port,
            "commands_preview": [
                f"# Managed Switch ({switch_id})",
                "configure terminal",
                f"interface {switch_port}",
                "  no power-over-ethernet",
                "  ! sleep 3s",
                "  power-over-ethernet",
                "end",
            ],
            "status": "success",
            "message": f"[模擬模式] 已對 {switch_id} Port {switch_port} 執行 PoE 斷電重啟",
        }

    def change_vlan(self, switch_id: str, switch_port: str, vlan: int) -> dict[str, Any]:
        return {
            "mode": "mock",
            "switch_id": switch_id,
            "switch_port": switch_port,
            "vlan": vlan,
            "commands_preview": [
                f"# Managed Switch ({switch_id})",
                "configure terminal",
                f"interface {switch_port}",
                f"  vlan access {vlan}",
                "end",
                "write memory",
            ],
            "status": "success",
            "message": f"[模擬模式] 已將 {switch_id} Port {switch_port} 切換至 VLAN {vlan}",
        }

    def set_port_admin_state(self, switch_id: str, switch_port: str, enabled: bool) -> dict[str, Any]:
        action_cmd = "no shutdown" if enabled else "shutdown"
        state_zh = "啟用 (Enable)" if enabled else "停用 (Disable / Shutdown)"
        return {
            "mode": "mock",
            "switch_id": switch_id,
            "switch_port": switch_port,
            "admin_status": "up" if enabled else "down",
            "commands_preview": [
                f"# Managed Switch ({switch_id})",
                "configure terminal",
                f"interface {switch_port}",
                f"  {action_cmd}",
                "end",
                "write memory",
            ],
            "status": "success",
            "message": f"[模擬模式] 已對 {switch_id} Port {switch_port} 執行埠位{state_zh}",
        }


class MockArpDhcpCollector(ArpDhcpCollector):
    """模擬核心交換器 ARP / DHCP 租約 MAC <-> IP 對應表。"""

    def __init__(self, db: Database) -> None:
        self.db = db

    def collect_arp_table(self) -> dict[str, ArpLeaseRecord]:
        rows = self.db.fetch_all(
            "SELECT mac_address, ip_address, dhcp_hostname FROM active_bindings WHERE mac_address IS NOT NULL AND ip_address IS NOT NULL"
        )
        records: dict[str, ArpLeaseRecord] = {}
        for r in rows:
            mac = str(r["mac_address"]).lower()
            records[mac] = ArpLeaseRecord(
                mac_address=mac,
                ip_address=str(r["ip_address"]),
                source="mock_arp_dhcp",
                hostname=r.get("dhcp_hostname"),
            )
        extra = {
            "02:00:5e:01:06:a1": ("10.0.10.106", "PC-A-06"),
            "02:00:5e:02:04:a1": ("10.0.20.104", "PC-B-04"),
        }
        for mac, (ip, host) in extra.items():
            records.setdefault(
                mac,
                ArpLeaseRecord(mac_address=mac, ip_address=ip, source="mock_dhcp", hostname=host),
            )
        return records
