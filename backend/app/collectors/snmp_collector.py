"""正式環境 SNMP 輪詢採集器（支援 SNMPv3 SHA256/AES256 與 SNMPv2c）。

使用標準 IF-MIB / BRIDGE-MIB / Q-BRIDGE-MIB / LLDP-MIB / POWER-ETHERNET-MIB / IP-MIB，
透過 Net-SNMP (`snmpbulkwalk` / `snmpwalk`) 高速擷取實體埠狀態、MAC Table (FDB)、VLAN、LLDP 鄰居、PoE 與 ARP 表。
"""

from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any

from ..config import settings
from .base import ArpDhcpCollector, ArpLeaseRecord, PortTelemetry, SwitchCollector
from .netmiko_collector import NetmikoSwitchCollector

STANDARD_OIDS = {
    "sysName": "1.3.6.1.2.1.1.5.0",
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",
    "ifAlias": "1.3.6.1.2.1.31.1.1.1.18",
    "ifAdminStatus": "1.3.6.1.2.1.2.2.1.7",
    "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "dot1dBasePortIfIndex": "1.3.6.1.2.1.17.1.4.1.2",
    "dot1qTpFdbPort": "1.3.6.1.2.1.17.7.1.2.2.1.2",
    "dot1qPvid": "1.3.6.1.2.1.17.7.1.4.5.1.1",
    "lldpLocPortId": "1.0.8802.1.1.2.1.3.7.1.3",
    "lldpLocPortDesc": "1.0.8802.1.1.2.1.3.7.1.4",
    "lldpRemChassisId": "1.0.8802.1.1.2.1.4.1.1.5",
    "lldpRemPortId": "1.0.8802.1.1.2.1.4.1.1.7",
    "lldpRemPortDesc": "1.0.8802.1.1.2.1.4.1.1.8",
    "lldpRemSysName": "1.0.8802.1.1.2.1.4.1.1.9",
    "lldpRemSysDesc": "1.0.8802.1.1.2.1.4.1.1.10",
    "lldpRemSysCapSupported": "1.0.8802.1.1.2.1.4.1.1.11",
    "lldpRemSysCapEnabled": "1.0.8802.1.1.2.1.4.1.1.12",
    "lldpRemManAddrIfId": "1.0.8802.1.1.2.1.4.2.1.4",
    "pethPsePortDetectionStatus": "1.3.6.1.2.1.105.1.1.1.6",
    "ipNetToMediaPhysAddress": "1.3.6.1.2.1.4.22.1.2",
}

PHYS_PORT_RE = re.compile(
    r"^(\d+/\d+/\d+|\d+/\d+|\d{1,3}|[A-H]\d{1,2}|(Gi|Fa|Te|Tw|Eth|Ethernet|ge-|xe-|et-|port)\S+)$",
    re.IGNORECASE,
)

# 精準辨識無線 AP 命名與 LLDP 系統描述（避免誤判 laptop / app / map / switch）
AP_TOKEN_RE = re.compile(
    r"(?:^|[\s_\-/\.])(?:i?ap|wap|uap)(?:[\s_\-/\.]?\d+|[\s_\-/\.][a-z0-9]|$)|aruba[\s_\-]?ap|ap\d{2,4}",
    re.IGNORECASE,
)
AP_EXPLICIT_KEYWORDS = (
    "arubaos (model:",
    "aos-10",
    "aos10",
    "instant ap",
    "access point",
    "wireless ap",
    "wlan",
    "wi-fi",
    "wifi",
    "capwap",
    "ruckus",
    "unifi",
    "meraki mr",
    "air-ap",
)
SWITCH_HINT_KEYWORDS = (
    "arubaos-cx",
    "aoscx",
    "procurve",
    "switch",
    "catalyst",
    "nexus",
    "juniper ex",
)


def has_wlan_ap_capability(raw_cap: str | None) -> bool:
    """依 IEEE 802.1AB LLDP-MIB (LldpSystemCapabilitiesMap) 判斷是否具 wlanAccessPoint (bit 3, 0x10)。"""
    if not raw_cap:
        return False
    low = raw_cap.strip().lower()
    if "wlan" in low or "accesspoint" in low:
        return True
    cleaned = re.sub(r"^0x", "", low)
    hex_bytes = re.findall(r"[0-9a-f]{2}", cleaned)
    if hex_bytes:
        try:
            first_byte = int(hex_bytes[0], 16)
            return bool(first_byte & 0x10)
        except ValueError:
            return False
    return False


def has_switch_bridge_capability(raw_cap: str | None) -> bool:
    """判斷 LLDP 鄰居是否具備 Bridge/Switch (bit 2, 0x20) 且非純 WLAN AP。"""
    if not raw_cap or has_wlan_ap_capability(raw_cap):
        return False
    low = raw_cap.strip().lower()
    if "bridge" in low:
        return True
    cleaned = re.sub(r"^0x", "", low)
    hex_bytes = re.findall(r"[0-9a-f]{2}", cleaned)
    if hex_bytes:
        try:
            first_byte = int(hex_bytes[0], 16)
            return bool(first_byte & 0x20)
        except ValueError:
            return False
    return False


def is_wireless_ap_candidate(
    neighbor: str | None = None,
    sys_desc: str | None = None,
    if_alias: str | None = None,
    cap_enabled: str | None = None,
    lldp_type: str | None = None,
) -> bool:
    """綜合判斷交換器埠位是否連接無線 AP（LLDP Capability / 系統描述 / 名稱 / 埠位備註）。"""
    if (lldp_type or "").strip().lower() == "wireless ap":
        return True
    if has_wlan_ap_capability(cap_enabled):
        return True
    combined = f"{neighbor or ''} {sys_desc or ''} {if_alias or ''}".strip()
    if not combined:
        return False
    low = combined.lower()
    if any(k in low for k in AP_EXPLICIT_KEYWORDS):
        return True
    if any(k in low for k in SWITCH_HINT_KEYWORDS):
        return False
    return bool(AP_TOKEN_RE.search(combined))


def is_snmp_configured() -> bool:
    ver = settings.snmp_version
    if ver in ("2", "2c"):
        return bool(settings.snmp_community.strip())
    return bool(
        settings.snmp_v3_user.strip()
        and settings.snmp_v3_auth_key.strip()
        and settings.snmp_v3_auth_key.strip() != "CHANGE_ME"
    ) or bool(settings.snmp_community.strip())


def _build_snmp_base_args(host: str, dev: dict[str, Any] | None = None, force_version: str | None = None) -> list[str]:
    dev = dev or {}
    dev_ver = str(force_version or dev.get("snmp_version") or "").strip().lower()
    if dev_ver in ("", "auto", "default"):
        ver = str(settings.snmp_version or "3").lower()
    else:
        ver = dev_ver
    use_v2c = ver in ("2", "2c") or (not settings.snmp_v3_user.strip() and bool(dev.get("snmp_community") or settings.snmp_community.strip()))

    bin_name = "snmpbulkwalk" if shutil.which("snmpbulkwalk") else "snmpwalk"
    if not shutil.which(bin_name):
        raise RuntimeError("容器內找不到 snmpbulkwalk / snmpwalk 指令，請重新建置 Docker 映像 (docker compose up -d --build)")

    # -On: 輸出純數字 OID, -Oq: 僅輸出 OID 與值, -t 3 -r 1: 單次 3 秒重試 1 次
    cmd = [bin_name, "-On", "-Oq", "-t", "3", "-r", "1"]
    if use_v2c:
        community = str(dev.get("snmp_community") or settings.snmp_community or "public")
        cmd.extend(["-v2c", "-c", community])
    else:
        user = str(dev.get("snmp_v3_user") or settings.snmp_v3_user)
        level = str(dev.get("snmp_v3_level") or settings.snmp_v3_level or "authPriv")
        auth_proto = str(dev.get("snmp_v3_auth_protocol") or settings.snmp_v3_auth_protocol or "SHA256")
        auth_key = str(dev.get("snmp_v3_auth_key") or settings.snmp_v3_auth_key)
        priv_proto = str(dev.get("snmp_v3_priv_protocol") or settings.snmp_v3_priv_protocol or "AES256")
        priv_key = str(dev.get("snmp_v3_priv_key") or settings.snmp_v3_priv_key)
        cmd.extend(["-v3", "-u", user, "-l", level])
        if level.lower() in ("authnopriv", "authpriv"):
            cmd.extend(["-a", auth_proto, "-A", auth_key])
        if level.lower() == "authpriv":
            cmd.extend(["-x", priv_proto, "-X", priv_key])

    port = int(dev.get("snmp_port") or 161)
    cmd.append(f"{host}:{port}")
    return cmd


def snmp_walk_oid(host: str, oid: str, dev: dict[str, Any] | None = None, required: bool = False) -> dict[str, str]:
    """執行 snmpbulkwalk 並回傳 {oid_suffix: value}；若設為 auto 且 v3 失敗時可自動嘗試 v2c。"""
    dev_dict = dev or {}
    cmd = _build_snmp_base_args(host, dev_dict) + [oid]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
    if proc.returncode != 0:
        dev_ver = str(dev_dict.get("snmp_version") or "").strip().lower()
        has_v2c_fallback = bool(dev_dict.get("snmp_community") or settings.snmp_community.strip())
        if dev_ver in ("", "auto", "default") and "-v3" in cmd and has_v2c_fallback:
            cmd_v2 = _build_snmp_base_args(host, dev_dict, force_version="2c") + [oid]
            proc = subprocess.run(cmd_v2, capture_output=True, text=True, timeout=25)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        if required:
            raise RuntimeError(f"SNMP 查詢失敗 ({host}): {err or f'exit {proc.returncode}'}")
        return {}

    prefix = f".{oid.lstrip('.')}."
    exact = f".{oid.lstrip('.')}"
    out: dict[str, str] = {}
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line or "No Such" in line or "No more variables" in line:
            continue
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        full_oid, raw_val = parts[0], parts[1].strip()
        if raw_val.startswith('"') and raw_val.endswith('"'):
            raw_val = raw_val[1:-1]
        if full_oid == exact:
            out["0"] = raw_val
        elif full_oid.startswith(prefix):
            out[full_oid[len(prefix) :]] = raw_val
    return out


def _normalize_snmp_mac(raw: str) -> str | None:
    cleaned = raw.strip().replace("-", ":").replace(" ", ":")
    parts = [p for p in cleaned.split(":") if p]
    if len(parts) == 6 and all(re.match(r"^[0-9a-fA-F]{1,2}$", p) for p in parts):
        return ":".join(p.zfill(2).lower() for p in parts)
    hex_only = re.sub(r"[^0-9a-fA-F]", "", raw).lower()
    if len(hex_only) == 12:
        return ":".join(hex_only[i : i + 2] for i in range(0, 12, 2))
    return None


class SnmpSwitchCollector(SwitchCollector):
    """透過 SNMPv2c / SNMPv3 輪詢交換器實體埠狀態、MAC FDB、VLAN、LLDP 與 PoE；寫入控制委派給 SSH。"""

    def __init__(self, inventory: dict[str, dict[str, Any]]) -> None:
        self.inventory = inventory
        self._ssh_ctrl = NetmikoSwitchCollector(inventory)

    def collect_ports(self, switch_id: str) -> list[PortTelemetry]:
        dev = self.inventory[switch_id]
        host = str(dev["mgmt_ip"])

        if_names = snmp_walk_oid(host, STANDARD_OIDS["ifName"], dev, required=True)
        if not if_names:
            raise RuntimeError(f"SNMP 連線成功但 {host} 未回傳任何介面 (IF-MIB ifName 為空)")

        if_alias_map = snmp_walk_oid(host, STANDARD_OIDS["ifAlias"], dev)
        admin_map = snmp_walk_oid(host, STANDARD_OIDS["ifAdminStatus"], dev)
        oper_map = snmp_walk_oid(host, STANDARD_OIDS["ifOperStatus"], dev)
        speed_map = snmp_walk_oid(host, STANDARD_OIDS["ifHighSpeed"], dev)
        bridge_to_if = snmp_walk_oid(host, STANDARD_OIDS["dot1dBasePortIfIndex"], dev)
        fdb_map = snmp_walk_oid(host, STANDARD_OIDS["dot1qTpFdbPort"], dev)
        pvid_map = snmp_walk_oid(host, STANDARD_OIDS["dot1qPvid"], dev)
        lldp_loc = snmp_walk_oid(host, STANDARD_OIDS["lldpLocPortId"], dev)
        lldp_loc_desc = snmp_walk_oid(host, STANDARD_OIDS["lldpLocPortDesc"], dev)
        lldp_chassis = snmp_walk_oid(host, STANDARD_OIDS["lldpRemChassisId"], dev)
        lldp_rem_port = snmp_walk_oid(host, STANDARD_OIDS["lldpRemPortId"], dev)
        lldp_rem_pdesc = snmp_walk_oid(host, STANDARD_OIDS["lldpRemPortDesc"], dev)
        lldp_rem = snmp_walk_oid(host, STANDARD_OIDS["lldpRemSysName"], dev)
        lldp_desc = snmp_walk_oid(host, STANDARD_OIDS["lldpRemSysDesc"], dev)
        lldp_cap = snmp_walk_oid(host, STANDARD_OIDS["lldpRemSysCapEnabled"], dev)
        lldp_man = snmp_walk_oid(host, STANDARD_OIDS["lldpRemManAddrIfId"], dev)
        poe_map = snmp_walk_oid(host, STANDARD_OIDS["pethPsePortDetectionStatus"], dev)

        # 建立 bridgePort -> ifIndex 與 ifIndex -> portName 對照
        if_to_port: dict[str, str] = {}
        for idx, name in if_names.items():
            if PHYS_PORT_RE.match(name.strip()):
                if_to_port[idx] = name.strip()

        port_names_set = set(if_to_port.values())
        port_lower_map = {p.lower(): p for p in port_names_set}
        port_tail_map: dict[str, str] = {}
        for p in port_names_set:
            tail = p.split("/")[-1].lower()
            port_tail_map.setdefault(tail, p)

        def _resolve_lldp_port(loc_num: str) -> str:
            for cand in (lldp_loc.get(loc_num, "").strip(), lldp_loc_desc.get(loc_num, "").strip()):
                if not cand:
                    continue
                if cand in port_names_set:
                    return cand
                if cand.lower() in port_lower_map:
                    return port_lower_map[cand.lower()]
                c_tail = cand.split("/")[-1].lower()
                if c_tail in port_tail_map:
                    return port_tail_map[c_tail]
            if loc_num in if_to_port:
                return if_to_port[loc_num]
            br_if = bridge_to_if.get(loc_num)
            if br_if and br_if in if_to_port:
                return if_to_port[br_if]
            return lldp_loc.get(loc_num, "").strip() or lldp_loc_desc.get(loc_num, "").strip()

        # 解析 Q-BRIDGE-MIB FDB: 統計每埠所有 MAC 數量（偵測下接 Hub/小型 Switch）與跨 VLAN（偵測 Trunk）
        mac_by_if: dict[str, tuple[str, int | None]] = {}
        macs_by_if: dict[str, set[str]] = {}
        vlans_by_if: dict[str, set[int]] = {}
        for suffix, br_port in fdb_map.items():
            segs = suffix.split(".")
            if len(segs) != 7:
                continue
            try:
                vlan_id = int(segs[0])
                mac_str = ":".join(f"{int(x):02x}" for x in segs[1:7])
            except ValueError:
                continue
            if_idx = bridge_to_if.get(br_port, br_port)
            if if_idx in if_to_port:
                macs_by_if.setdefault(if_idx, set()).add(mac_str)
                vlans_by_if.setdefault(if_idx, set()).add(vlan_id)
                if if_idx not in mac_by_if:
                    mac_by_if[if_idx] = (mac_str, vlan_id)

        # 預設 PVID（bridgePort -> vlan）
        pvid_by_if: dict[str, int] = {}
        for br_port, val in pvid_map.items():
            if val.isdigit():
                if_idx = bridge_to_if.get(br_port, br_port)
                pvid_by_if[if_idx] = int(val)

        # LLDP 鄰居對照（名稱、對端埠號、系統描述、能力位元、Chassis MAC、管理 IP）
        lldp_by_port: dict[str, str] = {}
        lldp_rem_port_by_port: dict[str, str] = {}
        lldp_desc_by_port: dict[str, str] = {}
        lldp_cap_by_port: dict[str, str] = {}
        lldp_mac_by_port: dict[str, str] = {}
        lldp_ip_by_port: dict[str, str] = {}
        for suffix, rem_name in lldp_rem.items():
            segs = suffix.split(".")
            if len(segs) >= 2 and rem_name:
                loc_port = _resolve_lldp_port(segs[1])
                if loc_port:
                    lldp_by_port[loc_port] = rem_name
        for suffix, rport in lldp_rem_port.items():
            segs = suffix.split(".")
            if len(segs) >= 2 and rport:
                loc_port = _resolve_lldp_port(segs[1])
                if loc_port:
                    lldp_rem_port_by_port[loc_port] = rport.strip()[:40]
        for suffix, rpdesc in lldp_rem_pdesc.items():
            segs = suffix.split(".")
            if len(segs) >= 2 and rpdesc:
                loc_port = _resolve_lldp_port(segs[1])
                if loc_port and loc_port not in lldp_rem_port_by_port:
                    lldp_rem_port_by_port[loc_port] = rpdesc.strip()[:40]
        for suffix, desc_val in lldp_desc.items():
            segs = suffix.split(".")
            if len(segs) >= 2 and desc_val:
                loc_port = _resolve_lldp_port(segs[1])
                if loc_port:
                    lldp_desc_by_port[loc_port] = desc_val
        for suffix, cap_val in lldp_cap.items():
            segs = suffix.split(".")
            if len(segs) >= 2 and cap_val:
                loc_port = _resolve_lldp_port(segs[1])
                if loc_port:
                    lldp_cap_by_port[loc_port] = cap_val
        for suffix, ch_val in lldp_chassis.items():
            segs = suffix.split(".")
            if len(segs) >= 2 and ch_val:
                loc_port = _resolve_lldp_port(segs[1])
                mac_c = _normalize_snmp_mac(ch_val)
                if loc_port and mac_c:
                    lldp_mac_by_port[loc_port] = mac_c
        for suffix in lldp_man.keys():
            # suffix: <timeMark>.<locPortNum>.<remIdx>.<addrSubtype=1>.<addrLen=4>.<ip1>.<ip2>.<ip3>.<ip4>
            segs = suffix.split(".")
            if len(segs) >= 9 and segs[3] == "1" and segs[4] == "4":
                loc_port = _resolve_lldp_port(segs[1])
                if loc_port:
                    lldp_ip_by_port[loc_port] = ".".join(segs[5:9])

        # PoE 狀態（suffix = "<group>.<portNum>" -> 3=delivering, 2=searching）
        poe_by_portnum: dict[str, str] = {}
        for suffix, status_val in poe_map.items():
            segs = suffix.split(".")
            pnum = segs[-1]
            if status_val in ("3", "deliveringPower"):
                poe_by_portnum[pnum] = "delivering"
            elif status_val in ("2", "searching"):
                poe_by_portnum[pnum] = "searching"

        results: list[PortTelemetry] = []
        for if_idx, port_name in if_to_port.items():
            adm_raw = str(admin_map.get(if_idx, "1")).lower()
            oper_raw = str(oper_map.get(if_idx, "2")).lower()
            is_admin_down = adm_raw in ("2", "down")
            is_oper_up = oper_raw in ("1", "up")
            port_status = "admin-down" if is_admin_down else ("up" if is_oper_up else "down")

            spd_raw = speed_map.get(if_idx, "0")
            spd_int = int(spd_raw) if spd_raw.isdigit() else 0
            if not is_oper_up or spd_int == 0:
                speed_label = "auto"
            elif spd_int >= 10000:
                speed_label = f"{spd_int // 1000}G"
            else:
                speed_label = f"{spd_int}M"

            mac_addr, fdb_vlan = mac_by_if.get(if_idx, (None, None))
            if not mac_addr:
                mac_addr = lldp_mac_by_port.get(port_name)
            mac_set = macs_by_if.get(if_idx, set())
            mac_count = len(mac_set) if mac_set else (1 if mac_addr else 0)
            vlans_seen = set(vlans_by_if.get(if_idx, set()))
            pvid_val = pvid_by_if.get(if_idx)
            if pvid_val:
                vlans_seen.add(pvid_val)
            vlan_id = pvid_val or fdb_vlan
            tagged_vlans_str = ",".join(str(v) for v in sorted(vlans_seen)) if len(vlans_seen) >= 2 else (str(vlan_id) if vlan_id else None)

            neighbor = lldp_by_port.get(port_name)
            remote_port = lldp_rem_port_by_port.get(port_name)
            sys_desc = lldp_desc_by_port.get(port_name)
            cap_val = lldp_cap_by_port.get(port_name)
            if_alias = if_alias_map.get(if_idx, "").strip() or None
            mgmt_ip = lldp_ip_by_port.get(port_name)
            p_tail = port_name.split("/")[-1]
            poe_status = poe_by_portnum.get(p_tail, "off")

            is_switch_peer = has_switch_bridge_capability(cap_val) or any(
                k in f"{neighbor or ''} {sys_desc or ''}".lower() for k in SWITCH_HINT_KEYWORDS
            )
            if is_wireless_ap_candidate(neighbor=neighbor, sys_desc=sys_desc, if_alias=if_alias, cap_enabled=cap_val):
                dev_type = "Wireless AP"
                if not neighbor:
                    neighbor = if_alias or (f"AP-{mac_addr.replace(':', '')[-6:].upper()}" if mac_addr else None)
            elif is_switch_peer:
                dev_type = "Switch"
            else:
                dev_type = NetmikoSwitchCollector._classify_lldp(neighbor, poe_status)

            # 自動判別埠位角色：ap / uplink / trunk / hub (單埠多 MAC 疑似接小型 Switch/Hub) / access
            alias_low = (if_alias or "").lower()
            if dev_type == "Wireless AP":
                role_hint = "ap"
            elif is_switch_peer or "uplink" in alias_low:
                role_hint = "trunk" if (len(vlans_seen) >= 2 and "uplink" not in alias_low) else "uplink"
            elif "trunk" in alias_low or (len(vlans_seen) >= 2 and dev_type not in ("IP Phone", "IP Phone + PC")):
                role_hint = "trunk"
            elif port_status == "up" and (
                "hub" in alias_low
                or (mac_count >= 2 and dev_type not in ("IP Phone", "IP Phone + PC"))
                or mac_count >= 3
            ):
                role_hint = "hub"
            else:
                role_hint = "access"

            results.append(
                PortTelemetry(
                    switch_id=switch_id,
                    switch_port=port_name,
                    port_status=port_status,
                    admin_status="down" if is_admin_down else "up",
                    vlan=vlan_id,
                    speed_mbps=speed_label,
                    mac_address=mac_addr,
                    lldp_device_type=dev_type,
                    lldp_neighbor=neighbor,
                    lldp_remote_port=remote_port,
                    lldp_sys_desc=sys_desc,
                    lldp_mgmt_ip=mgmt_ip,
                    mac_count=mac_count,
                    tagged_vlans=tagged_vlans_str,
                    port_role_hint=role_hint,
                    poe_status=poe_status,
                    poe_watts=15.0 if (poe_status == "delivering" and dev_type == "Wireless AP") else (5.0 if poe_status == "delivering" else 0.0),
                )
            )
        return results

    def bounce_poe(self, switch_id: str, switch_port: str) -> dict[str, Any]:
        return self._ssh_ctrl.bounce_poe(switch_id, switch_port)

    def change_vlan(self, switch_id: str, switch_port: str, vlan: int) -> dict[str, Any]:
        return self._ssh_ctrl.change_vlan(switch_id, switch_port, vlan)

    def set_port_admin_state(self, switch_id: str, switch_port: str, enabled: bool) -> dict[str, Any]:
        return self._ssh_ctrl.set_port_admin_state(switch_id, switch_port, enabled)


class SnmpArpCollector(ArpDhcpCollector):
    """透過 SNMP IP-MIB (ipNetToMediaPhysAddress) 從 L3 核心交換器或防火牆抓取全網 MAC <-> IP。"""

    def __init__(self, host: str, dev: dict[str, Any] | None = None) -> None:
        self.host = host
        self.dev = dev or {}

    def collect_arp_table(self) -> dict[str, ArpLeaseRecord]:
        arp_raw = snmp_walk_oid(self.host, STANDARD_OIDS["ipNetToMediaPhysAddress"], self.dev, required=False)
        records: dict[str, ArpLeaseRecord] = {}
        for suffix, val in arp_raw.items():
            segs = suffix.split(".")
            if len(segs) < 5:
                continue
            ip_addr = ".".join(segs[-4:])
            mac_norm = _normalize_snmp_mac(val)
            if mac_norm:
                records[mac_norm] = ArpLeaseRecord(mac_address=mac_norm, ip_address=ip_addr, source="snmp_arp")
        return records
