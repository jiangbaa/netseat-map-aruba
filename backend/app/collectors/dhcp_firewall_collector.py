"""正式環境 ARP / DHCP 租約採集器範本（Palo Alto XML API + Windows Server DHCP WinRM）。

負責補齊「MAC Address <-> IP Address」的最後一哩路。
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET

from ..config import settings
from .base import ArpDhcpCollector, ArpLeaseRecord
from .netmiko_collector import normalize_mac


class PaloAltoArpCollector(ArpDhcpCollector):
    """透過 Palo Alto 防火牆 XML API 抓取全網 ARP Table。"""

    def __init__(self, host: str | None = None, api_key: str | None = None, verify_ssl: bool = False) -> None:
        self.host = host or settings.palo_alto_host
        self.api_key = api_key or settings.palo_alto_api_key
        self.verify_ssl = verify_ssl

    def collect_arp_table(self) -> dict[str, ArpLeaseRecord]:
        import httpx

        url = f"https://{self.host}/api/"
        params = {
            "type": "op",
            "cmd": "<show><arp><entry name='all'/></arp></show>",
            "key": self.api_key,
        }
        resp = httpx.get(url, params=params, verify=self.verify_ssl, timeout=15.0)
        resp.raise_for_status()

        root = ET.fromstring(resp.text)
        records: dict[str, ArpLeaseRecord] = {}
        for entry in root.findall(".//entries/entry"):
            ip = (entry.findtext("ip") or "").strip()
            mac = (entry.findtext("mac") or "").strip()
            if ip and mac and mac != "(incomplete)":
                norm = normalize_mac(mac)
                records[norm] = ArpLeaseRecord(
                    mac_address=norm,
                    ip_address=ip,
                    source="palo_alto_arp",
                )
        return records


class WindowsDhcpCollector(ArpDhcpCollector):
    """透過 WinRM / PowerShell 向 Windows Server DHCP 抓取最新 Lease 租約表。"""

    def __init__(self, scopes: list[str] | None = None) -> None:
        self.host = settings.win_dhcp_host
        self.user = settings.win_dhcp_user
        self.password = settings.win_dhcp_pass
        self.scopes = scopes or ["10.10.10.0", "10.10.20.0", "10.10.30.0", "10.10.50.0"]

    def collect_arp_table(self) -> dict[str, ArpLeaseRecord]:
        import winrm

        session = winrm.Session(f"http://{self.host}:5985/wsman", auth=(self.user, self.password), transport="ntlm")
        scopes_ps = ",".join(f"'{s}'" for s in self.scopes)
        ps_script = (
            f"@({scopes_ps}) | ForEach-Object {{ "
            "Get-DhcpServerv4Lease -ScopeId $_ | Select-Object IPAddress,ClientId,HostName "
            "} | ConvertTo-Json -Compress"
        )
        result = session.run_ps(ps_script)
        if result.status_code != 0:
            raise RuntimeError(result.std_err.decode("utf-8", errors="ignore"))

        items = json.loads(result.std_out.decode("utf-8") or "[]")
        if isinstance(items, dict):
            items = [items]

        records: dict[str, ArpLeaseRecord] = {}
        for item in items:
            ip = str(item.get("IPAddress", "")).strip()
            raw_mac = str(item.get("ClientId", "")).strip()
            if ip and raw_mac:
                norm = normalize_mac(raw_mac)
                records[norm] = ArpLeaseRecord(
                    mac_address=norm,
                    ip_address=ip,
                    source="windows_dhcp",
                    hostname=item.get("HostName"),
                )
        return records
