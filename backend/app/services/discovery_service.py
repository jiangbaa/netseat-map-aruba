"""核心探索、遠端控制、資安偵測與根因分析 (RCA) 服務。

串聯核心/接入交換器、邊界防火牆、無線基地台、目錄/DHCP 服務、NMS 監控與 GELF 日誌轉發。
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..collectors.aruba_aoscx_collector import Aruba8100CoreArpCollector
from ..collectors.base import ArpDhcpCollector, SwitchCollector
from ..collectors.dhcp_firewall_collector import PaloAltoArpCollector, WindowsDhcpCollector
from ..collectors.mock_collector import MockArpDhcpCollector, MockSwitchCollector
from ..collectors.netmiko_collector import NetmikoSwitchCollector
from ..collectors.zabbix_collector import ZabbixTelemetryClient
from ..config import settings
from ..database import Database
from .graylog_client import send_gelf_log
from .webhook_alert import send_alert_webhook

# 常見非授權消費級路由器 / 小型交換器 OUI 前綴（用於加強 Rogue Device 辨識）
ROGUE_OUI_HINTS = {
    "c8:2a:14": "TP-Link Tech",
    "b0:be:76": "Tenda / TP-Link Router",
    "14:cc:20": "TP-Link Tech",
    "f4:ec:38": "TP-Link Tech",
    "00:1e:58": "D-Link Consumer",
    "e8:de:27": "TP-Link Consumer",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class DiscoveryService:
    """根據 DISCOVERY_MODE 自動切換 Mock 模擬或正式內網採集器。"""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.switch_collector, self.arp_collectors = self._build_collectors()
        self.zabbix = ZabbixTelemetryClient()

    def _build_collectors(self) -> tuple[SwitchCollector, list[ArpDhcpCollector]]:
        if settings.is_mock:
            return MockSwitchCollector(self.db), [MockArpDhcpCollector(self.db)]

        import yaml

        inv_file = Path(settings.inventory_path)
        raw = yaml.safe_load(inv_file.read_text(encoding="utf-8")) if inv_file.exists() else {}
        all_switches = (raw.get("core_switches", []) or []) + (raw.get("access_switches", []) or [])
        switch_inv = {item["switch_id"]: item for item in all_switches}

        arp_sources: list[ArpDhcpCollector] = []
        arp_cfg = raw.get("arp_and_dhcp_sources", {})
        if arp_cfg.get("aruba_8100_core_arp", {}).get("enabled"):
            core_id = arp_cfg["aruba_8100_core_arp"].get("switch_id")
            if core_id in switch_inv:
                arp_sources.append(Aruba8100CoreArpCollector(switch_inv[core_id]["mgmt_ip"]))
        if arp_cfg.get("palo_alto_firewall", {}).get("enabled"):
            pa = arp_cfg["palo_alto_firewall"]
            arp_sources.append(PaloAltoArpCollector(host=pa.get("host"), verify_ssl=pa.get("verify_ssl", False)))
        if arp_cfg.get("windows_dhcp", {}).get("enabled"):
            wd = arp_cfg["windows_dhcp"]
            arp_sources.append(WindowsDhcpCollector(scopes=wd.get("scopes")))
        return NetmikoSwitchCollector(switch_inv), arp_sources

    def _bool_val(self, val: bool) -> Any:
        return bool(val) if self.db.is_postgres else (1 if val else 0)

    def log_audit(
        self,
        event_type: str,
        operator: str,
        target_ref: str,
        detail: str,
        severity: str = "info",
        extra: dict[str, Any] | None = None,
    ) -> None:
        now = _now_iso()
        graylog_enabled = self.db.get_setting("graylog_enabled", "true").lower() == "true"
        gelf_res = (
            send_gelf_log(event_type, operator, target_ref, detail, severity, extra)
            if graylog_enabled
            else {"sent": False}
        )
        self.db.execute(
            "INSERT INTO audit_logs (event_type, operator, target_ref, detail, severity, graylog_sent, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (event_type, operator, target_ref, detail, severity, self._bool_val(bool(gelf_res.get("sent"))), now),
        )

    def record_history(
        self,
        event_type: str,
        detail: str,
        seat_id: str | None = None,
        switch_id: str | None = None,
        switch_port: str | None = None,
        mac_address: str | None = None,
        ip_address: str | None = None,
        old_value: str | None = None,
        new_value: str | None = None,
    ) -> None:
        self.db.execute(
            """INSERT INTO device_history
               (event_type, seat_id, switch_id, switch_port, mac_address, ip_address, old_value, new_value, detail, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (event_type, seat_id, switch_id, switch_port, mac_address, ip_address, old_value, new_value, detail, _now_iso()),
        )

    def run_full_scan(self, simulate_event: bool = False, operator: str = "scheduler") -> dict[str, Any]:
        """執行一輪全網自動探索：掃描核心與接入交換器、比對 MAC/IP 異動、偵測非法設備並視策略自動阻斷。"""
        now = _now_iso()
        auto_block = self.db.get_setting("auto_block_rogue", "false").lower() == "true"
        quarantine_vlan = int(self.db.get_setting("quarantine_vlan", "999") or "999")

        switches = self.db.fetch_all(
            "SELECT switch_id, hostname, vendor, device_role, device_status FROM network_devices "
            "WHERE device_role IN ('core_switch', 'access_switch') ORDER BY device_role, switch_id"
        )

        arp_map = {}
        for collector in self.arp_collectors:
            try:
                arp_map.update(collector.collect_arp_table())
            except Exception:
                pass

        seat_rows = self.db.fetch_all(
            """
            SELECT s.seat_id, s.seat_type, s.expected_mac, p.switch_id, p.switch_port, e.name AS emp_name
            FROM seats s
            JOIN patch_panels p ON p.jack_id = s.jack_id
            LEFT JOIN employees e ON e.seat_id = s.seat_id
            """
        )
        expected_by_port = {(r["switch_id"], r["switch_port"]): r for r in seat_rows}

        prev_rows = self.db.fetch_all("SELECT * FROM active_bindings")
        prev_map = {(r["switch_id"], r["switch_port"]): r for r in prev_rows}

        updated_ports = 0
        anomalies: list[dict[str, Any]] = []
        auto_blocked_count = 0

        for sw in switches:
            sw_id = sw["switch_id"]
            if isinstance(self.switch_collector, MockSwitchCollector):
                ports = self.switch_collector.collect_ports(sw_id, simulate_event=simulate_event)
            else:
                ports = self.switch_collector.collect_ports(sw_id)

            for port in ports:
                key = (port.switch_id, port.switch_port)
                prev = prev_map.get(key) or {}
                mac_norm = port.mac_address.lower() if port.mac_address else None
                arp_rec = arp_map.get(mac_norm) if mac_norm else None
                ip_addr = arp_rec.ip_address if arp_rec else (str(prev.get("ip_address")) if port.port_status == "up" and prev.get("ip_address") else None)
                dhcp_host = arp_rec.hostname if arp_rec else prev.get("dhcp_hostname")

                seat_meta = expected_by_port.get(key)
                seat_id = seat_meta["seat_id"] if seat_meta else None
                expected_mac = (
                    str(seat_meta["expected_mac"]).lower()
                    if seat_meta and seat_meta["expected_mac"]
                    else None
                )

                anomaly_flag = False
                anomaly_reason: str | None = None
                is_quarantined = bool(prev.get("quarantined"))
                port_status = port.port_status
                admin_status = port.admin_status
                vlan_val = port.vlan

                # 1. 非法設備偵測 (Rogue Device Detection)
                oui_prefix = mac_norm[:8] if mac_norm and len(mac_norm) >= 8 else ""
                if port_status == "up" and mac_norm and seat_meta:
                    if expected_mac and mac_norm != expected_mac:
                        anomaly_flag = True
                        vendor_hint = ROGUE_OUI_HINTS.get(oui_prefix) or port.mac_vendor or "未知設備"
                        anomaly_reason = f"MAC 與資產登錄 ({expected_mac}) 不符，偵測到未授權裝置 ({mac_norm} / {vendor_hint})"
                    elif not expected_mac and seat_meta.get("seat_type") == "vacant":
                        anomaly_flag = True
                        vendor_hint = ROGUE_OUI_HINTS.get(oui_prefix) or port.mac_vendor or "未知設備"
                        anomaly_reason = f"空位資訊座偵測到非法設備接入 ({mac_norm} / {vendor_hint})"

                if anomaly_flag:
                    anomalies.append(
                        {
                            "seat_id": seat_id,
                            "emp_name": seat_meta["emp_name"] if seat_meta else None,
                            "switch_id": port.switch_id,
                            "switch_port": port.switch_port,
                            "mac_address": mac_norm,
                            "expected_mac": expected_mac,
                            "ip_address": ip_addr,
                            "reason": anomaly_reason,
                        }
                    )
                    # 若開啟自動阻斷策略，自動將非法埠位隔離至 Quarantine VLAN 或關閉
                    if auto_block and not is_quarantined:
                        self.switch_collector.change_vlan(port.switch_id, port.switch_port, quarantine_vlan)
                        vlan_val = quarantine_vlan
                        is_quarantined = True
                        auto_blocked_count += 1
                        anomaly_reason = f"{anomaly_reason} [已自動隔離至 VLAN {quarantine_vlan}]"
                        self.record_history(
                            "port_blocked",
                            f"系統自動阻斷非法設備：{port.switch_id} {port.switch_port} 已切至隔離 VLAN {quarantine_vlan}",
                            seat_id=seat_id,
                            switch_id=port.switch_id,
                            switch_port=port.switch_port,
                            mac_address=mac_norm,
                            ip_address=ip_addr,
                            old_value=str(port.vlan),
                            new_value=f"VLAN {quarantine_vlan}",
                        )
                elif port_status == "down" and seat_meta and seat_meta.get("emp_name"):
                    anomaly_reason = "Port Link Down（同仁外出或網路線鬆脫）"
                elif port_status == "admin-down":
                    anomaly_reason = "埠位已由管理員手動停用 (Admin Shutdown)"
                elif prev.get("port_role") == "uplink" and float(port.utilization_pct or 0) >= float(self.db.get_setting("traffic_warn_pct", "75")):
                    anomaly_reason = f"上行鏈路負載偏高 ({port.utilization_pct}%)，封包遺失率 {port.packet_loss_pct}%"

                # 2. 紀錄狀態變化至 device_history（插拔 / IP 變更 / MAC 異動）
                prev_status = prev.get("port_status")
                if prev_status and prev_status != port_status and seat_id:
                    ev = "link_up" if port_status == "up" else "link_down"
                    self.record_history(
                        ev,
                        f"座位 {seat_id} ({port.switch_id} {port.switch_port}) 連線狀態由 {prev_status} 變更為 {port_status}",
                        seat_id=seat_id,
                        switch_id=port.switch_id,
                        switch_port=port.switch_port,
                        mac_address=mac_norm or prev.get("mac_address"),
                        ip_address=ip_addr,
                        old_value=prev_status,
                        new_value=port_status,
                    )
                elif (
                    port_status == "up"
                    and ip_addr
                    and prev.get("ip_address")
                    and str(prev.get("ip_address")) != str(ip_addr)
                    and seat_id
                ):
                    self.record_history(
                        "ip_change",
                        f"座位 {seat_id} 偵測到 IP 變更：{prev.get('ip_address')} → {ip_addr}",
                        seat_id=seat_id,
                        switch_id=port.switch_id,
                        switch_port=port.switch_port,
                        mac_address=mac_norm,
                        ip_address=ip_addr,
                        old_value=str(prev.get("ip_address")),
                        new_value=str(ip_addr),
                    )

                self.db.execute(
                    """
                    UPDATE active_bindings SET
                        mac_address = ?,
                        mac_vendor = COALESCE(?, mac_vendor),
                        ip_address = ?,
                        dhcp_hostname = ?,
                        vlan = ?,
                        admin_status = ?,
                        port_status = ?,
                        speed_mbps = ?,
                        rx_mbps = ?,
                        tx_mbps = ?,
                        utilization_pct = ?,
                        packet_loss_pct = ?,
                        crc_errors = ?,
                        lldp_device_type = ?,
                        lldp_neighbor = ?,
                        poe_status = ?,
                        poe_watts = ?,
                        quarantined = ?,
                        anomaly_flag = ?,
                        anomaly_reason = ?,
                        last_seen = ?
                    WHERE switch_id = ? AND switch_port = ?
                    """,
                    (
                        mac_norm,
                        port.mac_vendor,
                        ip_addr,
                        dhcp_host,
                        vlan_val,
                        admin_status,
                        port_status,
                        port.speed_mbps,
                        port.rx_mbps,
                        port.tx_mbps,
                        port.utilization_pct,
                        port.packet_loss_pct,
                        port.crc_errors,
                        port.lldp_device_type,
                        port.lldp_neighbor,
                        port.poe_status,
                        port.poe_watts,
                        self._bool_val(is_quarantined),
                        self._bool_val(anomaly_flag),
                        anomaly_reason,
                        now,
                        port.switch_id,
                        port.switch_port,
                    ),
                )
                updated_ports += 1

        # 同步 Zabbix 流量遙測
        zbx_summary = None
        if self.db.get_setting("zabbix_enabled", "true").lower() == "true":
            zbx_summary = self.zabbix.sync_into_database(self.db, now)

        mode_label = "模擬探索模式" if settings.is_mock else "Aruba AOS-CX 正式掃描"
        summary = (
            f"[{mode_label}] 掃描完成：更新 {len(switches)} 台交換器共 {updated_ports} 個實體埠，"
            f"偵測到 {len(anomalies)} 筆非法/異常接入"
            + (f"（已自動隔離 {auto_blocked_count} 埠）" if auto_blocked_count else "")
        )
        self.log_audit("scan", operator, "ALL", summary, "warning" if anomalies else "info")

        for item in anomalies:
            send_alert_webhook(
                title=f"非法設備接入告警 ({item['seat_id']})",
                message=f"座位 {item['seat_id']} ({item['emp_name'] or '空位'}) 於 {item['switch_id']} {item['switch_port']} 偵測到 MAC {item['mac_address']}",
                severity="warning",
                extra=item,
            )

        return {
            "mode": settings.discovery_mode,
            "scanned_switches": len(switches),
            "updated_ports": updated_ports,
            "anomalies_count": len(anomalies),
            "auto_blocked_count": auto_blocked_count,
            "anomalies": anomalies,
            "zabbix": zbx_summary,
            "scanned_at": now,
            "message": summary,
        }

    def bounce_poe(self, switch_id: str, switch_port: str, operator: str, reason: str | None) -> dict[str, Any]:
        dev = self.db.fetch_one("SELECT poe_capable, model FROM network_devices WHERE switch_id = ?", (switch_id,))
        if dev and not bool(dev["poe_capable"]):
            raise ValueError(f"設備 {switch_id} ({dev['model']}) 不支援 PoE 供電重啟")
        result = self.switch_collector.bounce_poe(switch_id, switch_port)
        now = _now_iso()
        self.db.execute(
            "UPDATE active_bindings SET poe_status = 'delivering', last_seen = ? WHERE switch_id = ? AND switch_port = ?",
            (now, switch_id, switch_port),
        )
        self.log_audit(
            "poe_bounce",
            operator,
            f"{switch_id}:{switch_port}",
            f"執行 PoE 供電重啟 ({reason or 'IP Phone / 無線 AP 重開'}) - {result['message']}",
            "info",
        )
        return result

    def change_vlan(self, switch_id: str, switch_port: str, vlan: int, operator: str, reason: str | None) -> dict[str, Any]:
        prev = self.db.fetch_one(
            "SELECT vlan FROM active_bindings WHERE switch_id = ? AND switch_port = ?",
            (switch_id, switch_port),
        )
        result = self.switch_collector.change_vlan(switch_id, switch_port, vlan)
        now = _now_iso()
        self.db.execute(
            "UPDATE active_bindings SET vlan = ?, quarantined = ?, last_seen = ? WHERE switch_id = ? AND switch_port = ?",
            (vlan, self._bool_val(vlan == int(self.db.get_setting("quarantine_vlan", "999"))), now, switch_id, switch_port),
        )
        self.log_audit(
            "vlan_change",
            operator,
            f"{switch_id}:{switch_port}",
            f"切換 Port VLAN {prev['vlan'] if prev else '?'} → {vlan} ({reason or 'IT 維運調整'})",
            "info",
        )
        return result

    def set_port_admin_state(
        self, switch_id: str, switch_port: str, enabled: bool, operator: str, reason: str | None
    ) -> dict[str, Any]:
        result = self.switch_collector.set_port_admin_state(switch_id, switch_port, enabled)
        now = _now_iso()
        if enabled:
            self.db.execute(
                """UPDATE active_bindings SET admin_status = 'up', port_status = 'up', quarantined = ?,
                   anomaly_reason = NULL, last_seen = ? WHERE switch_id = ? AND switch_port = ?""",
                (self._bool_val(False), now, switch_id, switch_port),
            )
        else:
            self.db.execute(
                """UPDATE active_bindings SET admin_status = 'down', port_status = 'admin-down',
                   rx_mbps = 0, tx_mbps = 0, utilization_pct = 0, poe_status = 'off', poe_watts = 0,
                   anomaly_reason = ?, last_seen = ? WHERE switch_id = ? AND switch_port = ?""",
                (reason or "埠位已由管理員手動停用 (Admin Shutdown)", now, switch_id, switch_port),
            )
        seat_row = self.db.fetch_one(
            "SELECT s.seat_id FROM seats s JOIN patch_panels p ON p.jack_id = s.jack_id "
            "WHERE p.switch_id = ? AND p.switch_port = ?",
            (switch_id, switch_port),
        )
        self.record_history(
            "link_up" if enabled else "port_blocked",
            f"管理員 {operator} {'啟用' if enabled else '停用'}埠位 {switch_id} {switch_port} ({reason or '手動操作'})",
            seat_id=seat_row["seat_id"] if seat_row else None,
            switch_id=switch_id,
            switch_port=switch_port,
            old_value="down" if enabled else "up",
            new_value="up" if enabled else "admin-down",
        )
        self.log_audit(
            "port_enable" if enabled else "port_disable",
            operator,
            f"{switch_id}:{switch_port}",
            f"遠端{'啟用 (no shutdown)' if enabled else '停用 (shutdown)'}埠位 ({reason or '遠端故障排除'})",
            "info" if enabled else "warning",
        )
        return result

    def quarantine_port(
        self,
        switch_id: str,
        switch_port: str,
        quarantine: bool,
        mode: str,
        operator: str,
        reason: str | None,
    ) -> dict[str, Any]:
        """資安隔離/阻斷非法設備（支援 Shutdown 關閉埠位 或 切換至 Quarantine VLAN 999）。"""
        now = _now_iso()
        q_vlan = int(self.db.get_setting("quarantine_vlan", "999") or "999")
        seat_row = self.db.fetch_one(
            "SELECT s.seat_id FROM seats s JOIN patch_panels p ON p.jack_id = s.jack_id "
            "WHERE p.switch_id = ? AND p.switch_port = ?",
            (switch_id, switch_port),
        )
        if quarantine:
            if mode == "quarantine_vlan":
                res = self.switch_collector.change_vlan(switch_id, switch_port, q_vlan)
                self.db.execute(
                    """UPDATE active_bindings SET vlan = ?, quarantined = ?, anomaly_flag = ?,
                       anomaly_reason = ?, last_seen = ? WHERE switch_id = ? AND switch_port = ?""",
                    (q_vlan, self._bool_val(True), self._bool_val(True), f"資安隔離中 (VLAN {q_vlan})：{reason or '非法設備阻斷'}", now, switch_id, switch_port),
                )
            else:
                res = self.switch_collector.set_port_admin_state(switch_id, switch_port, enabled=False)
                self.db.execute(
                    """UPDATE active_bindings SET admin_status = 'down', port_status = 'admin-down',
                       quarantined = ?, anomaly_flag = ?, poe_status = 'off', poe_watts = 0,
                       rx_mbps = 0, tx_mbps = 0, utilization_pct = 0,
                       anomaly_reason = ?, last_seen = ? WHERE switch_id = ? AND switch_port = ?""",
                    (self._bool_val(True), self._bool_val(True), f"已資安阻斷停用 (Shutdown)：{reason or '非法設備阻斷'}", now, switch_id, switch_port),
                )
            self.record_history(
                "port_blocked",
                f"資安阻斷非法設備：{switch_id} {switch_port} ({mode})",
                seat_id=seat_row["seat_id"] if seat_row else None,
                switch_id=switch_id,
                switch_port=switch_port,
                new_value=f"quarantined ({mode})",
            )
            self.log_audit(
                "rogue_block",
                operator,
                f"{switch_id}:{switch_port}",
                f"已對非法設備執行阻斷 ({mode})：{reason or '未授權裝置'}",
                "critical",
            )
            return res

        # 解除隔離
        res = self.switch_collector.set_port_admin_state(switch_id, switch_port, enabled=True)
        self.db.execute(
            """UPDATE active_bindings SET admin_status = 'up', port_status = 'up', quarantined = ?,
               anomaly_flag = ?, anomaly_reason = NULL, last_seen = ? WHERE switch_id = ? AND switch_port = ?""",
            (self._bool_val(False), self._bool_val(False), now, switch_id, switch_port),
        )
        self.log_audit(
            "rogue_unblock",
            operator,
            f"{switch_id}:{switch_port}",
            f"管理員 {operator} 解除埠位隔離並恢復連線",
            "info",
        )
        return res

    def analyze_device_impact(self, device_id: str) -> dict[str, Any]:
        """根因分析與影響評估 (RCA / Blast Radius)：計算指定設備故障時受影響的下游設備、AP、伺服器、座位與部門。"""
        all_devs = self.db.fetch_all("SELECT * FROM network_devices")
        by_id = {d["switch_id"]: d for d in all_devs}
        if device_id not in by_id:
            raise ValueError(f"找不到設備 {device_id}")

        children_map: dict[str, list[dict[str, Any]]] = {}
        for d in all_devs:
            p = d.get("parent_device_id")
            if p:
                children_map.setdefault(p, []).append(d)

        # BFS 找出整個故障影響子樹
        impacted_ids: list[str] = []
        queue: deque[str] = deque([device_id])
        seen = {device_id}
        while queue:
            cur = queue.popleft()
            impacted_ids.append(cur)
            for child in children_map.get(cur, []):
                cid = child["switch_id"]
                if cid not in seen:
                    seen.add(cid)
                    queue.append(cid)

        impacted_devices = [by_id[i] for i in impacted_ids]
        impacted_switches = [d for d in impacted_devices if d["device_role"] in ("core_switch", "access_switch")]
        impacted_aps = [d for d in impacted_devices if d["device_role"] == "wireless_ap"]
        impacted_servers = [d for d in impacted_devices if d["device_role"] == "server"]

        # 查詢受影響的所有座位與員工
        placeholders = ", ".join("?" for _ in impacted_ids)
        seat_rows = self.db.fetch_all(
            f"""
            SELECT s.seat_id, s.floor, s.zone, p.switch_id, p.switch_port, e.name AS emp_name, e.dept, e.ext_number
            FROM seats s
            JOIN patch_panels p ON p.jack_id = s.jack_id
            LEFT JOIN employees e ON e.seat_id = s.seat_id
            WHERE p.switch_id IN ({placeholders})
            ORDER BY s.floor, s.seat_id
            """,
            tuple(impacted_ids),
        )

        dept_counts: dict[str, int] = {}
        floor_counts: dict[str, int] = {}
        affected_employees = 0
        for r in seat_rows:
            floor_counts[r["floor"]] = floor_counts.get(r["floor"], 0) + 1
            if r.get("emp_name"):
                affected_employees += 1
                dept = r.get("dept") or "未分類"
                dept_counts[dept] = dept_counts.get(dept, 0) + 1

        wireless_clients = sum(int(ap.get("connected_clients") or 0) for ap in impacted_aps)
        root_dev = by_id[device_id]

        # 嚴重度分級
        if root_dev["device_role"] in ("firewall", "core_switch"):
            severity = "critical"
            recommendation = (
                "此為核心骨幹節點，故障將造成全區連線中斷！建議立即檢查主機房雙電源模組、LACP 光纖模組 (SFP+) 與備援切換狀態。"
            )
        elif root_dev["device_role"] == "access_switch":
            recommendation = (
                f"將造成 {root_dev['floor']} 區域有線座位與無線基地台中斷。請優先檢查 {root_dev['idf_room']} 機櫃電源與上行光纖鏈路。"
            )
            severity = "high"
        else:
            severity = "medium"
            recommendation = f"單一 {root_dev['device_role']} 節點影響範圍有限，可遠端檢查上層交換器 {root_dev.get('parent_device_id')} 埠位 {root_dev.get('parent_port')}。"

        return {
            "root_device": {
                "switch_id": root_dev["switch_id"],
                "model": root_dev["model"],
                "device_role": root_dev["device_role"],
                "floor": root_dev["floor"],
                "idf_room": root_dev["idf_room"],
                "rack_name": root_dev["rack_name"],
                "device_status": root_dev["device_status"],
            },
            "severity": severity,
            "recommendation": recommendation,
            "summary": {
                "impacted_devices_count": len(impacted_devices),
                "impacted_switches_count": len(impacted_switches),
                "impacted_aps_count": len(impacted_aps),
                "impacted_servers_count": len(impacted_servers),
                "impacted_seats_count": len(seat_rows),
                "impacted_employees_count": affected_employees,
                "impacted_wireless_clients": wireless_clients,
                "floors_affected": sorted(floor_counts.keys()),
            },
            "by_department": [{"dept": k, "employees": v} for k, v in sorted(dept_counts.items(), key=lambda x: -x[1])],
            "by_floor": [{"floor": k, "seats": v} for k, v in sorted(floor_counts.items())],
            "impacted_device_ids": impacted_ids,
            "impacted_seat_ids": [r["seat_id"] for r in seat_rows],
            "impacted_servers": [{"id": s["switch_id"], "os": s["os_version"], "floor": s["floor"]} for s in impacted_servers],
            "impacted_aps": [{"id": a["switch_id"], "floor": a["floor"], "clients": a["connected_clients"]} for a in impacted_aps],
        }
