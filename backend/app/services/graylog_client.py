"""Graylog GELF 日誌轉發客戶端（支援 GELF HTTP POST 與 GELF UDP 12201）。

將 NetSeat Map 的所有資安事件（非法 MAC 偵測、自動阻斷）、埠位遙控操作（Enable/Disable、PoE 重啟、VLAN 切換）
與探索稽核紀錄標準化為 GELF 1.1 JSON 格式推播至 Graylog 伺服器。
"""

from __future__ import annotations

import json
import logging
import socket
import time
import urllib.request
from typing import Any

from ..config import settings

logger = logging.getLogger("netseat.graylog")

SEVERITY_TO_SYSLOG_LEVEL = {
    "critical": 2,  # CRIT
    "error": 3,     # ERR
    "warning": 4,   # WARNING
    "info": 6,      # INFO
}


def build_gelf_payload(
    event_type: str,
    operator: str,
    target_ref: str,
    detail: str,
    severity: str = "info",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "version": "1.1",
        "host": "netseat-map-app",
        "short_message": f"[NetSeat:{event_type}] {target_ref} — {detail[:180]}",
        "full_message": detail,
        "timestamp": round(time.time(), 3),
        "level": SEVERITY_TO_SYSLOG_LEVEL.get(severity.lower(), 6),
        "_facility": "netseat-map",
        "_event_type": event_type,
        "_operator": operator,
        "_target_ref": target_ref,
        "_severity": severity,
    }
    if extra:
        for k, v in extra.items():
            if v is not None:
                payload[f"_{k}"] = v
    return payload


def send_gelf_log(
    event_type: str,
    operator: str,
    target_ref: str,
    detail: str,
    severity: str = "info",
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """傳送 GELF 1.1 結構化日誌至 Graylog。未設定位址時回傳預覽結果供本地稽核檢視。"""
    payload = build_gelf_payload(event_type, operator, target_ref, detail, severity, extra)
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    # 1. GELF HTTP Input (例如：http://<log-server>:12201/gelf)
    if settings.graylog_gelf_url:
        try:
            req = urllib.request.Request(
                settings.graylog_gelf_url,
                data=encoded,
                headers={"Content-Type": "application/json; charset=utf-8"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                ok = 200 <= resp.status < 300
                return {"sent": ok, "transport": "gelf_http", "endpoint": settings.graylog_gelf_url, "payload": payload}
        except Exception as exc:
            logger.warning("Graylog GELF HTTP 傳送失敗: %s", exc)
            return {"sent": False, "transport": "gelf_http", "endpoint": settings.graylog_gelf_url, "error": str(exc), "payload": payload}

    # 2. GELF UDP Input
    if settings.graylog_udp_host:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2.0)
            sock.sendto(encoded, (settings.graylog_udp_host, settings.graylog_udp_port))
            sock.close()
            return {
                "sent": True,
                "transport": "gelf_udp",
                "endpoint": f"{settings.graylog_udp_host}:{settings.graylog_udp_port}",
                "payload": payload,
            }
        except Exception as exc:
            logger.warning("Graylog GELF UDP 傳送失敗: %s", exc)
            return {"sent": False, "transport": "gelf_udp", "error": str(exc), "payload": payload}

    # 未設定外部 Graylog 時回傳模擬轉發資訊
    logger.info("[GELF 模擬預覽] %s", payload["short_message"])
    return {
        "sent": False,
        "transport": "mock_preview",
        "endpoint": "未設定 GRAYLOG_GELF_URL（本機預覽模式）",
        "payload": payload,
    }
