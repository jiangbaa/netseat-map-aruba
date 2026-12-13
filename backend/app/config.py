"""系統組態設定：控制 Mock 模擬模式與正式環境掃描模式之切換。"""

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
    alert_webhook_url: str = os.getenv("ALERT_WEBHOOK_URL", "")
    switch_ssh_username: str = os.getenv("SWITCH_SSH_USERNAME", "")
    switch_ssh_password: str = os.getenv("SWITCH_SSH_PASSWORD", "")
    switch_ssh_enable_secret: str = os.getenv("SWITCH_SSH_ENABLE_SECRET", "")
    palo_alto_host: str = os.getenv("PALO_ALTO_HOST", "")
    palo_alto_api_key: str = os.getenv("PALO_ALTO_API_KEY", "")
    win_dhcp_host: str = os.getenv("WIN_DHCP_HOST", "")
    win_dhcp_user: str = os.getenv("WIN_DHCP_USER", "")
    win_dhcp_pass: str = os.getenv("WIN_DHCP_PASS", "")

    @property
    def is_mock(self) -> bool:
        return self.discovery_mode != "production"


settings = Settings()
