"""未授權 MAC / 關鍵設備斷線告警 Webhook 推播模組（支援 Teams / Slack / n8n）。"""

from __future__ import annotations

import json
import logging
import urllib.request
from typing import Any

from ..config import settings

logger = logging.getLogger("netseat.webhook")


def send_alert_webhook(title: str, message: str, severity: str = "warning", extra: dict[str, Any] | None = None) -> bool:
    """發送告警至外部 Webhook；若未設定 ALERT_WEBHOOK_URL 則僅寫入本機日誌。"""
    payload = {
        "source": "NetSeat-Map",
        "severity": severity,
        "title": title,
        "message": message,
        "details": extra or {},
    }
    if not settings.alert_webhook_url:
        logger.info("[Webhook 未設定，改記本機日誌] %s - %s", title, message)
        return False

    try:
        req = urllib.request.Request(
            settings.alert_webhook_url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return 200 <= resp.status < 300
    except Exception as exc:
        logger.warning("發送 Webhook 告警失敗: %s", exc)
        return False
