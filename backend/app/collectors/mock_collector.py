"""Mock 模擬採集器：模擬 Aruba CX 6100 (48P PoE+) 與 Aruba CX 8100 (24P 10G Core) 輪詢與維運指令。"""

from __future__ import annotations

import random
from typing import Any

from ..database import Database
from .base import ArpDhcpCollector, ArpLeaseRecord, PortTelemetry, SwitchCollector


class MockSwitchCollector(SwitchCollector):
    """以資料庫現有 6100/8100 完整實體埠為基準，模擬 AOS-CX 輪詢與 PoE / VLAN 維運操作。"""

    def __init__(self, db: Database) -> None:
        self.db = db

    def collect_ports(self, switch_id: str, simulate_event: bool = False) -> list[PortTelemetry]:
        rows = self.db.fetch_all(
            "SELECT * FROM active_bindings WHERE switch_id = ? ORDER BY switch_port",
            (switch_id,),
        )
        telemetry: list[PortTelemetry] = []
        for row in rows:
            poe_watts = float(row["poe_watts"] or 0.0)
            if row["poe_status"] == "delivering" and poe_watts > 0:
                poe_watts = round(max(1.5, poe_watts + random.uniform(-0.2, 0.2)), 1)

            telemetry.append(
                PortTelemetry(
                    switch_id=row["switch_id"],
                    switch_port=row["switch_port"],
                    port_status=row["port_status"],
                    vlan=row["vlan"],
                    speed_mbps=row["speed_mbps"],
                    mac_address=row["mac_address"],
                    lldp_device_type=row["lldp_device_type"],
                    lldp_neighbor=row["lldp_neighbor"],
                    poe_status=row["poe_status"] or "off",
                    poe_watts=poe_watts,
                )
            )

        if simulate_event and telemetry and switch_id.startswith("SW-"):
            candidates = [
                t
                for t in telemetry
                if (switch_id == "SW-5F-6100-01" and t.switch_port == "1/1/6")
                or (switch_id == "SW-6F-6100-01" and t.switch_port == "1/1/3")
            ]
            if candidates:
                target = random.choice(candidates)
                if target.port_status == "down":
                    target.port_status = "up"
                    target.speed_mbps = "1000M"
                    target.mac_address = (
                        "00:1b:44:11:3a:b6"
                        if target.switch_id == "SW-5F-6100-01"
                        else "00:1b:44:66:1a:03"
                    )
                    target.lldp_device_type = "IP Phone + PC"
                    target.lldp_neighbor = "Yealink-T46U (模擬恢復連線)"
                    target.poe_status = "delivering"
                    target.poe_watts = 5.2
                else:
                    target.port_status = "down"
                    target.speed_mbps = "auto"
                    target.mac_address = None
                    target.lldp_device_type = None
                    target.lldp_neighbor = None
                    target.poe_status = "searching"
                    target.poe_watts = 0.0
        return telemetry

    def bounce_poe(self, switch_id: str, switch_port: str) -> dict[str, Any]:
        return {
            "mode": "mock",
            "switch_id": switch_id,
            "switch_port": switch_port,
            "commands_preview": [
                f"# Aruba AOS-CX ({switch_id})",
                "configure terminal",
                f"interface {switch_port}",
                "  no power-over-ethernet",
                "  ! sleep 3s",
                "  power-over-ethernet",
                "end",
            ],
            "status": "success",
            "message": f"[模擬模式] 已對 Aruba 6100 ({switch_id}) Port {switch_port} 執行 PoE 斷電重啟",
        }

    def change_vlan(self, switch_id: str, switch_port: str, vlan: int) -> dict[str, Any]:
        return {
            "mode": "mock",
            "switch_id": switch_id,
            "switch_port": switch_port,
            "vlan": vlan,
            "commands_preview": [
                f"# Aruba AOS-CX ({switch_id})",
                "configure terminal",
                f"interface {switch_port}",
                f"  vlan access {vlan}",
                "end",
                "write memory",
            ],
            "status": "success",
            "message": f"[模擬模式] 已將 Aruba ({switch_id}) Port {switch_port} 切換至 VLAN {vlan}",
        }


class MockArpDhcpCollector(ArpDhcpCollector):
    """模擬 Aruba CX 8100 Core Switch (`show arp all-vrfs`) 回傳之全網 MAC <-> IP 表。"""

    MOCK_ARP_MAP = {
        "90:20:c2:61:00:11": ("10.10.254.11", "sw-5f-6100-01.corp.local"),
        "90:20:c2:61:00:12": ("10.10.254.11", "sw-5f-6100-01.corp.local"),
        "90:20:c2:61:00:21": ("10.10.254.21", "sw-6f-6100-01.corp.local"),
        "90:20:c2:61:00:22": ("10.10.254.21", "sw-6f-6100-01.corp.local"),
        "90:20:c2:81:00:01": ("10.10.254.1", "core-8100-01.corp.local"),
        "90:20:c2:81:00:02": ("10.10.254.1", "core-8100-01.corp.local"),
        "90:20:c2:81:00:03": ("10.10.254.1", "core-8100-01.corp.local"),
        "90:20:c2:81:00:04": ("10.10.254.1", "core-8100-01.corp.local"),
        "d4:f4:be:aa:01:01": ("10.10.254.254", "fw-pa-hq-01.corp.local"),
        "3c:ec:ef:10:01:01": ("10.10.100.11", "esxi-node-01.corp.local"),
        "3c:ec:ef:10:01:02": ("10.10.100.12", "esxi-node-02.corp.local"),
        "3c:ec:ef:10:01:10": ("10.10.1.10", "dc-dhcp-01.corp.local"),
        "00:11:32:aa:99:12": ("10.10.100.20", "nas-core-01.corp.local"),
        "00:1b:44:11:3a:b1": ("10.10.30.101", "WORKSTATION-RD01"),
        "00:1b:44:11:3a:b2": ("10.10.30.102", "WORKSTATION-RD02"),
        "de:ad:be:ef:99:13": ("10.10.30.199", "Personal-MacBook-Pro"),
        "00:1b:44:11:3a:b4": ("10.10.30.104", "WORKSTATION-RD04"),
        "00:1b:44:11:3a:b5": ("10.10.30.105", "WORKSTATION-RD05"),
        "00:1b:44:11:3a:b6": ("10.10.30.106", "WORKSTATION-RD06"),
        "00:1b:44:11:3a:b7": ("10.10.30.107", "WORKSTATION-RD07"),
        "00:1b:44:22:4c:01": ("10.10.10.201", "OPS-MGR-PC"),
        "00:1b:44:22:4c:02": ("10.10.10.202", "NETOPS-PC01"),
        "00:1b:44:22:4c:03": ("10.10.10.203", "SEC-WORKSTATION-01"),
        "00:1b:44:22:4c:05": ("10.10.10.205", "SYSOPS-PC05"),
        "00:1b:44:22:4c:06": ("10.10.10.206", "HELPDESK-PHONE"),
        "00:1b:44:99:01:01": ("10.10.20.51", "Polycom-Trio-8800"),
        "a4:5d:36:cc:88:01": ("10.10.40.24", "Ricoh-MP-C4504"),
        "00:1b:44:66:1a:01": ("10.10.10.111", "SALES-PC01"),
        "00:1b:44:66:1a:02": ("10.10.10.112", "SALES-PC02"),
        "00:1b:44:66:1a:03": ("10.10.10.113", "SALES-PC03"),
        "00:1b:44:66:1a:04": ("10.10.10.114", "SALES-PC04"),
        "00:1b:44:66:2b:01": ("10.10.10.121", "HR-PC01"),
        "00:1b:44:66:2b:02": ("10.10.10.122", "HR-ADMIN-PC02"),
        "c8:2a:14:77:00:99": ("10.10.50.88", "TP-Link-MiniSwitch"),
        "00:1b:44:66:3c:02": ("10.10.50.14", "FIN-PC02"),
    }

    def collect_arp_table(self) -> dict[str, ArpLeaseRecord]:
        return {
            mac: ArpLeaseRecord(
                mac_address=mac,
                ip_address=ip,
                source="mock_aruba_8100_arp",
                hostname=host,
            )
            for mac, (ip, host) in self.MOCK_ARP_MAP.items()
        }
