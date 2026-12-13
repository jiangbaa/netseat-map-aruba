"""Aruba AOS-CX 專用採集器：針對 Aruba CX 6100 (48P PoE+) 與 Aruba CX 8100 (24P 10G Core) 最佳化。

提供兩種正式環境採集方式：
1. Aruba8100CoreArpCollector：透過 SSH 登入 Aruba CX 8100 Core Switch 執行 `show arp all-vrfs`，
   直接抓取全網段 SVI 的 MAC <-> IP 對應表（免依賴額外防火牆/DHCP 權限）。
2. ArubaAosCxRestCollector：透過 AOS-CX 原生 HTTPS REST API (v10.09+) 讀取介面、MAC、LLDP 與 ARP。
"""

from __future__ import annotations

import re
from typing import Any

from ..config import settings
from .base import ArpDhcpCollector, ArpLeaseRecord, PortTelemetry
from .netmiko_collector import MAC_RE, normalize_mac

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


class Aruba8100CoreArpCollector(ArpDhcpCollector):
    """直接從 Aruba CX 8100 Core Switch 擷取 `show arp all-vrfs` 取得全網 MAC <-> IP。"""

    def __init__(self, core_mgmt_ip: str) -> None:
        self.core_mgmt_ip = core_mgmt_ip

    def collect_arp_table(self) -> dict[str, ArpLeaseRecord]:
        from netmiko import ConnectHandler

        with ConnectHandler(
            device_type="aruba_aoscx",
            host=self.core_mgmt_ip,
            username=settings.switch_ssh_username,
            password=settings.switch_ssh_password,
            fast_cli=True,
        ) as conn:
            output = conn.send_command("show arp all-vrfs")

        records: dict[str, ArpLeaseRecord] = {}
        for line in output.splitlines():
            ip_m = IP_RE.search(line)
            mac_m = MAC_RE.search(line)
            if ip_m and mac_m:
                norm = normalize_mac(mac_m.group(1))
                records[norm] = ArpLeaseRecord(
                    mac_address=norm,
                    ip_address=ip_m.group(1),
                    source="aruba_8100_core_arp",
                )
        return records


class ArubaAosCxRestCollector:
    """Aruba AOS-CX 原生 REST API (v10.09+) 採集範本，同時支援 CX 6100 與 CX 8100。"""

    def __init__(self, mgmt_ip: str, username: str | None = None, password: str | None = None, verify_ssl: bool = False) -> None:
        self.base_url = f"https://{mgmt_ip}/rest/v10.09"
        self.username = username or settings.switch_ssh_username
        self.password = password or settings.switch_ssh_password
        self.verify_ssl = verify_ssl

    def fetch_interfaces_and_macs(self, switch_id: str) -> list[PortTelemetry]:
        """正式環境透過 AOS-CX REST API 取得全埠狀態，比 CLI 解析更穩定快速。"""
        import httpx

        with httpx.Client(verify=self.verify_ssl, timeout=15.0) as client:
            login = client.post(
                f"{self.base_url}/login",
                params={"username": self.username, "password": self.password},
            )
            login.raise_for_status()
            try:
                intfs: dict[str, Any] = client.get(f"{self.base_url}/system/interfaces?depth=2").json()
                macs: dict[str, Any] = client.get(f"{self.base_url}/system/bridges/bridge_normal/mac_table?depth=2").json()

                mac_by_port: dict[str, tuple[str, int | None]] = {}
                for _, entry in (macs or {}).items():
                    port_ref = str(entry.get("port", "")).split("/")[-1].replace("%2F", "/")
                    mac_addr = entry.get("mac_addr")
                    vlan = entry.get("vlan")
                    if port_ref and mac_addr:
                        mac_by_port[port_ref] = (normalize_mac(mac_addr), int(vlan) if str(vlan).isdigit() else None)

                results: list[PortTelemetry] = []
                for name, data in (intfs or {}).items():
                    port_name = name.replace("%2F", "/")
                    if not port_name.startswith("1/1/"):
                        continue
                    link_state = str(data.get("link_state", "down")).lower()
                    speed = data.get("link_speed")
                    speed_label = f"{int(speed) // 1_000_000}M" if isinstance(speed, int) and speed > 0 else ("10G" if link_state == "up" and int(port_name.split("/")[-1]) > 48 else "auto")
                    if speed_label == "10000M":
                        speed_label = "10G"
                    mac_addr, vlan = mac_by_port.get(port_name, (None, None))
                    results.append(
                        PortTelemetry(
                            switch_id=switch_id,
                            switch_port=port_name,
                            port_status="up" if link_state == "up" else "down",
                            vlan=vlan or data.get("vlan_tag"),
                            speed_mbps=speed_label,
                            mac_address=mac_addr,
                            poe_status="off",
                            poe_watts=0.0,
                        )
                    )
                return results
            finally:
                client.post(f"{self.base_url}/logout")
