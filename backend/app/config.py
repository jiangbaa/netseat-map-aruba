"""系統組態設定：控制 Mock 模擬模式與正式環境掃描模式，以及監控與日誌轉發設定。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    discovery_mode: str = os.getenv("DISCOVERY_MODE", "mock").lower()
    scan_interval_seconds: int = int(os.getenv("SCAN_INTERVAL_SECONDS", "300"))
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./netseat_mock.db")
    inventory_path: str = os.getenv(
        "DEVICES_INVENTORY_PATH",
        str(Path(__file__).resolve().parents[2] / "templates" / "devices_inventory.example.yaml"),
    )
    upload_dir: str = os.getenv(
        "FLOORPLAN_UPLOAD_DIR",
        str(Path(__file__).resolve().parents[1] / "static" / "uploads"),
    )

    # 交換器正式環境採集協定 (auto | snmp | ssh) 與 SSH / SNMP 憑證
    discovery_protocol: str = os.getenv("DISCOVERY_PROTOCOL", "auto").lower()
    switch_ssh_username: str = os.getenv("SWITCH_SSH_USERNAME", "")
    switch_ssh_password: str = os.getenv("SWITCH_SSH_PASSWORD", "")
    switch_ssh_enable_secret: str = os.getenv("SWITCH_SSH_ENABLE_SECRET", "")
    snmp_version: str = os.getenv("SNMP_VERSION", "3").lower()
    snmp_community: str = os.getenv("SNMP_COMMUNITY", "")
    snmp_v3_user: str = os.getenv("SNMP_V3_USER", "")
    snmp_v3_level: str = os.getenv("SNMP_V3_LEVEL", "authPriv")
    snmp_v3_auth_protocol: str = os.getenv("SNMP_V3_AUTH_PROTOCOL", "SHA256")
    snmp_v3_auth_key: str = os.getenv("SNMP_V3_AUTH_KEY", "")
    snmp_v3_priv_protocol: str = os.getenv("SNMP_V3_PRIV_PROTOCOL", "AES256")
    snmp_v3_priv_key: str = os.getenv("SNMP_V3_PRIV_KEY", "")

    # 無線 AP / 控制器遠端管理憑證（用於 LED 定位控制與終端 MAC 漫遊/斷線診斷，選填）
    ap_ssh_username: str = os.getenv("AP_SSH_USERNAME", "")
    ap_ssh_password: str = os.getenv("AP_SSH_PASSWORD", "")
    ap_controller_host: str = os.getenv("AP_CONTROLLER_HOST", "")

    # 邊界防火牆 ARP XML API
    palo_alto_host: str = os.getenv("PALO_ALTO_HOST", "")
    palo_alto_api_key: str = os.getenv("PALO_ALTO_API_KEY", "")

    # 目錄服務與 DHCP / DNS
    win_dhcp_host: str = os.getenv("WIN_DHCP_HOST", "")
    win_ad_host: str = os.getenv("WIN_AD_HOST", "")
    win_dns_domain: str = os.getenv("WIN_DNS_DOMAIN", "example.local")
    win_dhcp_user: str = os.getenv("WIN_DHCP_USER", "")
    win_dhcp_pass: str = os.getenv("WIN_DHCP_PASS", "")

    # NMS 監控系統 JSON-RPC API
    zabbix_url: str = os.getenv("ZABBIX_URL", "")
    zabbix_api_token: str = os.getenv("ZABBIX_API_TOKEN", "")

    # 集中式日誌伺服器 GELF 轉發設定
    graylog_gelf_url: str = os.getenv("GRAYLOG_GELF_URL", "")
    graylog_udp_host: str = os.getenv("GRAYLOG_UDP_HOST", "")
    graylog_udp_port: int = int(os.getenv("GRAYLOG_UDP_PORT", "12201"))

    # Webhook 告警推播
    alert_webhook_url: str = os.getenv("ALERT_WEBHOOK_URL", "")

    @property
    def is_mock(self) -> bool:
        return self.discovery_mode != "production"


settings = Settings()
