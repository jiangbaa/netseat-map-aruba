"""NMS 監控系統整合採集器：擷取設備在線狀態、鏈路頻寬負載 (Mbps / %) 與封包遺失率預警。

正式環境支援透過標準 JSON-RPC API（如 Zabbix 等相容 NMS）同步資料；
Mock 模擬模式下會對上行鏈路與存取埠產生擬真流量波動，便於測試瓶頸預警與監控連動。
"""

from __future__ import annotations

import logging
import random
from typing import Any

from ..config import settings
from ..database import Database

logger = logging.getLogger("netseat.nms")


class ZabbixTelemetryClient:
    """標準 JSON-RPC 監控系統客戶端。"""

    def __init__(self, url: str | None = None, api_token: str | None = None) -> None:
        raw_url = (url or settings.zabbix_url or "").strip()
        if raw_url:
            if not raw_url.startswith(("http://", "https://")):
                raw_url = f"http://{raw_url}"
            if "api_jsonrpc.php" not in raw_url:
                raw_url = raw_url.rstrip("/") + "/api_jsonrpc.php"
        self.url = raw_url
        self.api_token = api_token or settings.zabbix_api_token

    def _rpc(self, method: str, params: dict[str, Any]) -> Any:
        import httpx

        headers = {"Content-Type": "application/json-rpc"}
        if self.api_token:
            headers["Authorization"] = f"Bearer {self.api_token}"
        payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}
        with httpx.Client(verify=False, timeout=10.0) as client:
            resp = client.post(self.url, json=payload, headers=headers)
            if resp.status_code in (301, 302, 307, 308) and resp.headers.get("location"):
                resp = client.post(resp.headers["location"], json=payload, headers=headers)
        resp.raise_for_status()
        data = resp.json()
        if "error" in data:
            raise RuntimeError(f"NMS API Error: {data['error']}")
        return data.get("result")

    def fetch_live_triggers(self) -> list[dict[str, Any]]:
        if not self.api_token or not self.url:
            return []
        return self._rpc(
            "trigger.get",
            {
                "output": ["triggerid", "description", "priority", "lastchange"],
                "selectHosts": ["hostid", "host", "name"],
                "only_true": True,
                "active": True,
                "sortfield": "priority",
                "sortorder": "DESC",
                "limit": 30,
            },
        ) or []

    def sync_into_database(self, db: Database, now: str) -> dict[str, Any]:
        if not settings.is_mock and self.api_token and self.url:
            try:
                triggers = self.fetch_live_triggers()
                return {
                    "mode": "production",
                    "nms_url": self.url,
                    "synced_triggers": len(triggers),
                    "triggers": triggers,
                    "message": f"已自監控系統同步 {len(triggers)} 筆即時觸發器",
                }
            except Exception as exc:
                logger.warning("NMS API 連線失敗: %s", exc)
                return {
                    "mode": "production",
                    "nms_url": self.url,
                    "error": str(exc),
                    "message": f"NMS API 連線失敗：{exc}",
                }

        up_ports = db.fetch_all(
            "SELECT switch_id, switch_port, port_role, speed_mbps, rx_mbps, tx_mbps, utilization_pct, packet_loss_pct "
            "FROM active_bindings WHERE port_status = 'up'"
        )
        updated = 0
        bottlenecks: list[dict[str, Any]] = []
        warn_pct = float(db.get_setting("traffic_warn_pct", "75"))
        loss_warn = float(db.get_setting("packet_loss_warn_pct", "0.5"))

        for row in up_ports:
            cap_mbps = 10000.0 if row["speed_mbps"] == "10G" else 1000.0
            base_util = float(row["utilization_pct"] or 5.0)
            if row["switch_id"] in ("SW-ACC-B1", "SW-CORE-01") and row["switch_port"] in ("1/1/49", "1/1/3"):
                new_util = round(min(92.0, max(78.0, base_util + random.uniform(-2.0, 2.5))), 1)
                new_loss = round(max(0.5, float(row["packet_loss_pct"] or 0.65) + random.uniform(-0.08, 0.12)), 2)
            else:
                new_util = round(max(0.4, min(68.0, base_util + random.uniform(-2.5, 3.0))), 1)
                new_loss = round(max(0.0, float(row["packet_loss_pct"] or 0.0)), 2)

            total_mbps = cap_mbps * (new_util / 100.0)
            rx_mbps = round(total_mbps * 0.58, 1)
            tx_mbps = round(total_mbps * 0.42, 1)
            db.execute(
                """UPDATE active_bindings SET rx_mbps = ?, tx_mbps = ?, utilization_pct = ?, packet_loss_pct = ?, last_seen = ?
                   WHERE switch_id = ? AND switch_port = ?""",
                (rx_mbps, tx_mbps, new_util, new_loss, now, row["switch_id"], row["switch_port"]),
            )
            updated += 1
            if new_util >= warn_pct or new_loss >= loss_warn:
                bottlenecks.append(
                    {
                        "switch_id": row["switch_id"],
                        "switch_port": row["switch_port"],
                        "utilization_pct": new_util,
                        "packet_loss_pct": new_loss,
                    }
                )

        devs = db.fetch_all("SELECT switch_id, cpu_pct, mem_pct FROM network_devices WHERE device_status != 'down'")
        for d in devs:
            cpu = round(max(5.0, min(90.0, float(d["cpu_pct"] or 20.0) + random.uniform(-2.0, 2.5))), 1)
            mem = round(max(15.0, min(88.0, float(d["mem_pct"] or 40.0) + random.uniform(-1.0, 1.2))), 1)
            db.execute("UPDATE network_devices SET cpu_pct = ?, mem_pct = ? WHERE switch_id = ?", (cpu, mem, d["switch_id"]))

        return {
            "mode": "mock",
            "nms_url": self.url or "(未設定外部監控端點)",
            "updated_interfaces": updated,
            "bottleneck_count": len(bottlenecks),
            "bottlenecks": bottlenecks,
            "message": f"[監控指標同步完成] 更新 {updated} 個介面頻寬與封包遺失指標，偵測到 {len(bottlenecks)} 條瓶頸預警鏈路",
        }
