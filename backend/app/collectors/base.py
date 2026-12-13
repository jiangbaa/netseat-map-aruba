"""網路設備採集器抽象基底介面。

所有廠牌與通訊協定（Mock 範例、Netmiko SSH、SNMPv3、Palo Alto API、Windows DHCP）
均實作此標準資料模型與介面，待切換正式環境時無須更動上層 API 與前端邏輯。
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional


@dataclass
class PortTelemetry:
    switch_id: str
    switch_port: str
    port_status: str  # up / down / err-disabled
    vlan: Optional[int] = None
    speed_mbps: Optional[str] = None
    mac_address: Optional[str] = None
    lldp_device_type: Optional[str] = None
    lldp_neighbor: Optional[str] = None
    poe_status: str = "off"
    poe_watts: float = 0.0


@dataclass
class ArpLeaseRecord:
    mac_address: str
    ip_address: str
    source: str  # palo_alto_arp / windows_dhcp / core_switch_arp
    hostname: Optional[str] = None


class SwitchCollector(ABC):
    """交換器採集與維運操作抽象介面。"""

    @abstractmethod
    def collect_ports(self, switch_id: str) -> list[PortTelemetry]:
        """抓取指定交換器所有 Port 狀態、MAC 表與 LLDP 鄰居資訊。"""

    @abstractmethod
    def bounce_poe(self, switch_id: str, switch_port: str) -> dict[str, str]:
        """對指定 Port 執行重啟 PoE 供電（例如重開 IP Phone）。"""

    @abstractmethod
    def change_vlan(self, switch_id: str, switch_port: str, vlan: int) -> dict[str, str]:
        """變更指定 Access Port 的 VLAN 設定。"""


class ArpDhcpCollector(ABC):
    """防火牆 ARP / DHCP 租約採集介面（負責補齊 MAC <-> IP 對應）。"""

    @abstractmethod
    def collect_arp_table(self) -> dict[str, ArpLeaseRecord]:
        """回傳以小寫標準化 MAC Address 為 Key 的 IP 對應字典。"""
