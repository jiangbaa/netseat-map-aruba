"""網路設備採集器抽象基底介面。

支援標準交換器（SSH / REST / SNMPv3）、防火牆 ARP API、DHCP / 目錄服務、NMS 監控與 Mock 模擬採集器。
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Optional


@dataclass
class PortTelemetry:
    switch_id: str
    switch_port: str
    port_status: str  # up / down / err-disabled / admin-down
    admin_status: str = "up"  # up / down
    vlan: Optional[int] = None
    speed_mbps: Optional[str] = None
    mac_address: Optional[str] = None
    mac_vendor: Optional[str] = None
    rx_mbps: float = 0.0
    tx_mbps: float = 0.0
    utilization_pct: float = 0.0
    packet_loss_pct: float = 0.0
    crc_errors: int = 0
    lldp_device_type: Optional[str] = None
    lldp_neighbor: Optional[str] = None
    lldp_remote_port: Optional[str] = None
    lldp_sys_desc: Optional[str] = None
    lldp_mgmt_ip: Optional[str] = None
    mac_count: int = 1
    tagged_vlans: Optional[str] = None
    port_role_hint: Optional[str] = None
    poe_status: str = "off"
    poe_watts: float = 0.0


@dataclass
class ArpLeaseRecord:
    mac_address: str
    ip_address: str
    source: str  # firewall_arp / dhcp / core_switch_arp
    hostname: Optional[str] = None


class SwitchCollector(ABC):
    """交換器採集與遠端埠位控制抽象介面。"""

    @abstractmethod
    def collect_ports(self, switch_id: str) -> list[PortTelemetry]:
        """抓取指定交換器所有 Port 狀態、MAC 表、流量與 LLDP 鄰居資訊。"""

    @abstractmethod
    def bounce_poe(self, switch_id: str, switch_port: str) -> dict[str, Any]:
        """對指定 Port 執行重啟 PoE 供電（例如重啟 IP Phone 或無線 AP）。"""

    @abstractmethod
    def change_vlan(self, switch_id: str, switch_port: str, vlan: int) -> dict[str, Any]:
        """變更指定 Access Port 的 VLAN 設定。"""

    @abstractmethod
    def set_port_admin_state(self, switch_id: str, switch_port: str, enabled: bool) -> dict[str, Any]:
        """開啟或關閉指定交換器埠位（no shutdown / shutdown）。"""


class ArpDhcpCollector(ABC):
    """防火牆 ARP / DHCP 租約採集介面（負責補齊 MAC <-> IP 對應）。"""

    @abstractmethod
    def collect_arp_table(self) -> dict[str, ArpLeaseRecord]:
        """回傳以小寫標準化 MAC Address 為 Key 的 IP 對應字典。"""
