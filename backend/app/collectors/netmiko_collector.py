"""正式環境 SSH 採集器（基於 Netmiko，支援 AOS-CX 與 Cisco IOS-XE 等網管型交換器）。

待部署至正式內網並於 .env 設定 DISCOVERY_MODE=production 後啟用。
支援：介面狀態 / MAC Table (FDB) / LLDP / PoE 擷取，以及遠端 Port Enable/Disable、PoE 重啟與 VLAN 切換。
"""

from __future__ import annotations

import re
import time
from typing import Any

from ..config import settings
from .base import PortTelemetry, SwitchCollector

MAC_RE = re.compile(r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5}|[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})")


def normalize_mac(raw: str) -> str:
    hex_only = re.sub(r"[^0-9a-fA-F]", "", raw).lower()
    if len(hex_only) != 12:
        return raw.lower()
    return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))


class NetmikoSwitchCollector(SwitchCollector):
    """透過 SSH 連線實體交換器擷取 MAC Table、LLDP 鄰居與介面狀態，並執行 Port / PoE / VLAN 控制。"""

    def __init__(self, inventory: dict[str, dict[str, Any]]) -> None:
        self.inventory = inventory

    def _connect(self, switch_id: str):
        from netmiko import ConnectHandler  # 延遲載入，Mock 模式不強依賴

        dev = self.inventory[switch_id]
        raw_vendor = str(dev.get("vendor") or "aruba_aoscx").lower()
        device_type = "cisco_ios" if "cisco" in raw_vendor else "aruba_aoscx"
        return ConnectHandler(
            device_type=device_type,
            host=str(dev["mgmt_ip"]),
            port=int(dev.get("ssh_port", 22)),
            username=settings.switch_ssh_username,
            password=settings.switch_ssh_password,
            secret=settings.switch_ssh_enable_secret or settings.switch_ssh_password,
            conn_timeout=10,
            auth_timeout=10,
            fast_cli=True,
        )

    def collect_ports(self, switch_id: str) -> list[PortTelemetry]:
        dev = self.inventory[switch_id]
        vendor = dev["vendor"]
        with self._connect(switch_id) as conn:
            if vendor == "aruba_aoscx":
                intf_out = conn.send_command("show interface brief")
                mac_out = conn.send_command("show mac-address")
                lldp_out = conn.send_command("show lldp neighbor-info")
                poe_out = conn.send_command("show power-over-ethernet brief") if dev.get("poe_capable", True) else ""
                return self._parse_aruba_cx(switch_id, intf_out, mac_out, lldp_out, poe_out)

            intf_out = conn.send_command("show interfaces status")
            mac_out = conn.send_command("show mac address-table dynamic")
            lldp_out = conn.send_command("show lldp neighbors")
            poe_out = conn.send_command("show power inline")
            return self._parse_cisco_ios(switch_id, intf_out, mac_out, lldp_out, poe_out)

    def _parse_aruba_cx(
        self, switch_id: str, intf_out: str, mac_out: str, lldp_out: str, poe_out: str
    ) -> list[PortTelemetry]:
        mac_by_port: dict[str, tuple[str, int | None]] = {}
        for line in mac_out.splitlines():
            m = MAC_RE.search(line)
            if not m:
                continue
            parts = line.split()
            if len(parts) >= 4:
                mac_norm = normalize_mac(m.group(1))
                vlan = int(parts[1]) if parts[1].isdigit() else None
                port = parts[-1]
                mac_by_port[port] = (mac_norm, vlan)

        lldp_by_port: dict[str, str] = {}
        for line in lldp_out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and "/" in parts[0]:
                lldp_by_port[parts[0]] = parts[-1]

        poe_by_port: dict[str, tuple[str, float]] = {}
        for line in poe_out.splitlines():
            parts = line.split()
            if len(parts) >= 6 and "/" in parts[0]:
                status = "delivering" if "delivering" in line.lower() else "off"
                watts = 0.0
                for tok in parts:
                    if re.match(r"^\d+\.\d+$", tok):
                        watts = float(tok)
                        break
                poe_by_port[parts[0]] = (status, watts)

        results: list[PortTelemetry] = []
        for line in intf_out.splitlines():
            parts = line.split()
            if len(parts) < 5 or "/" not in parts[0]:
                continue
            port = parts[0]
            low_line = line.lower()
            is_admin_down = "admin" in low_line and "down" in low_line
            status = "admin-down" if is_admin_down else ("up" if "up" in low_line.split() else "down")
            mac_addr, vlan = mac_by_port.get(port, (None, None))
            neighbor = lldp_by_port.get(port)
            poe_status, poe_watts = poe_by_port.get(port, ("off", 0.0))
            device_type = self._classify_lldp(neighbor, poe_status)
            results.append(
                PortTelemetry(
                    switch_id=switch_id,
                    switch_port=port,
                    port_status=status,
                    admin_status="down" if is_admin_down else "up",
                    vlan=vlan,
                    speed_mbps="1000M" if status == "up" else "auto",
                    mac_address=mac_addr,
                    lldp_device_type=device_type,
                    lldp_neighbor=neighbor,
                    poe_status=poe_status,
                    poe_watts=poe_watts,
                )
            )
        return results

    def _parse_cisco_ios(
        self, switch_id: str, intf_out: str, mac_out: str, lldp_out: str, poe_out: str
    ) -> list[PortTelemetry]:
        mac_by_port: dict[str, tuple[str, int | None]] = {}
        for line in mac_out.splitlines():
            m = MAC_RE.search(line)
            if not m:
                continue
            parts = line.split()
            if len(parts) >= 4:
                vlan = int(parts[0]) if parts[0].isdigit() else None
                mac_by_port[parts[-1]] = (normalize_mac(m.group(1)), vlan)

        lldp_by_port: dict[str, str] = {}
        for line in lldp_out.splitlines():
            parts = line.split()
            if len(parts) >= 2 and re.match(r"^(Gi|Fa|Te|Tw)\d+", parts[1]):
                lldp_by_port[parts[1]] = parts[0]

        results: list[PortTelemetry] = []
        for line in intf_out.splitlines():
            parts = line.split()
            if len(parts) < 6 or not re.match(r"^(Gi|Fa|Te|Tw)\d+", parts[0]):
                continue
            port = parts[0]
            status = "up" if "connected" in parts else ("admin-down" if "disabled" in parts else "down")
            mac_addr, vlan = mac_by_port.get(port, (None, None))
            neighbor = lldp_by_port.get(port)
            poe_status = "delivering" if port in poe_out and "on" in poe_out.lower() else "off"
            results.append(
                PortTelemetry(
                    switch_id=switch_id,
                    switch_port=port,
                    port_status=status,
                    admin_status="down" if status == "admin-down" else "up",
                    vlan=vlan,
                    speed_mbps="1000M" if status == "up" else "auto",
                    mac_address=mac_addr,
                    lldp_device_type=self._classify_lldp(neighbor, poe_status),
                    lldp_neighbor=neighbor,
                    poe_status=poe_status,
                    poe_watts=5.0 if poe_status == "delivering" else 0.0,
                )
            )
        return results

    @staticmethod
    def _classify_lldp(neighbor: str | None, poe_status: str) -> str | None:
        if not neighbor:
            return "IP Phone" if poe_status == "delivering" else None
        low = neighbor.lower()
        if any(k in low for k in ("ap-", "aruba-ap", "c91", "uap")):
            return "Wireless AP"
        if any(k in low for k in ("yealink", "polycom", "cisco-cp", "sep", "avaya", "phone")):
            return "IP Phone + PC"
        if any(k in low for k in ("ricoh", "hp-laser", "canon", "printer")):
            return "Printer"
        return "PC"

    def bounce_poe(self, switch_id: str, switch_port: str) -> dict[str, Any]:
        dev = self.inventory[switch_id]
        vendor = dev["vendor"]
        with self._connect(switch_id) as conn:
            if vendor == "aruba_aoscx":
                conn.send_config_set([f"interface {switch_port}", "no power-over-ethernet"])
                time.sleep(3)
                conn.send_config_set([f"interface {switch_port}", "power-over-ethernet"])
            else:
                conn.send_config_set([f"interface {switch_port}", "power inline never"])
                time.sleep(3)
                conn.send_config_set([f"interface {switch_port}", "power inline auto"])
        return {
            "mode": "production",
            "switch_id": switch_id,
            "switch_port": switch_port,
            "status": "success",
            "message": f"已完成 {switch_id} Port {switch_port} 實體 PoE 供電重啟",
        }

    def change_vlan(self, switch_id: str, switch_port: str, vlan: int) -> dict[str, Any]:
        dev = self.inventory[switch_id]
        vendor = dev["vendor"]
        with self._connect(switch_id) as conn:
            if vendor == "aruba_aoscx":
                cmds = [f"interface {switch_port}", f"vlan access {vlan}"]
            else:
                cmds = [f"interface {switch_port}", f"switchport access vlan {vlan}"]
            conn.send_config_set(cmds)
            conn.save_config()
        return {
            "mode": "production",
            "switch_id": switch_id,
            "switch_port": switch_port,
            "vlan": vlan,
            "status": "success",
            "message": f"已將 {switch_id} Port {switch_port} 實體切換至 VLAN {vlan} 並存檔",
        }

    def set_port_admin_state(self, switch_id: str, switch_port: str, enabled: bool) -> dict[str, Any]:
        cmd = "no shutdown" if enabled else "shutdown"
        with self._connect(switch_id) as conn:
            conn.send_config_set([f"interface {switch_port}", cmd])
            conn.save_config()
        return {
            "mode": "production",
            "switch_id": switch_id,
            "switch_port": switch_port,
            "admin_status": "up" if enabled else "down",
            "status": "success",
            "message": f"已對實體交換器 {switch_id} Port {switch_port} 執行 {cmd} 並存檔",
        }
