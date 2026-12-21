"""通用展示用初始資料生成器（去識別化範例資料，不含任何實際單位人數、樓層或設備型號）。

部署至實際內網後，請透過 CSV 匯入、平面圖上傳與自訂 devices_inventory.yaml 建立實際拓撲資料。
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any


def _iso_offset(minutes_ago: int = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).isoformat(timespec="seconds")


# 通用展示區域（僅作為功能演示，不對應任何實體樓層或人數規模）
DEMO_UNITS: list[dict[str, Any]] = [
    {
        "floor": "Area-A",
        "building_floor": "Area-A",
        "unit_code": "A",
        "display_name": "範例區域 A（含主機房範例）",
        "dept_summary": "範例部門 A / 範例部門 B",
        "rack_count": 2,
        "idf_room": "MDF-Room-A",
        "switch_id": "SW-ACC-A1",
        "switch_ip": "10.0.254.11",
        "core_ports": ("1/1/1", "1/1/2"),
        "lag_name": "LAG1",
        "vlan_default": 10,
        "subnet_prefix": "10.0.10",
        "ext_base": 1001,
        "seat_count": 14,
        "staff_count": 10,
        "zones": [
            ("工作區 A1", "範例部門 A", ["工程師", "分析師", "管理師"], 10),
            ("工作區 A2", "範例部門 B", ["組長", "專員", "工程師"], 30),
        ],
    },
    {
        "floor": "Area-B",
        "building_floor": "Area-B",
        "unit_code": "B",
        "display_name": "範例區域 B（含樓層機櫃範例）",
        "dept_summary": "範例部門 C / 範例部門 D",
        "rack_count": 1,
        "idf_room": "IDF-Room-B",
        "switch_id": "SW-ACC-B1",
        "switch_ip": "10.0.254.12",
        "core_ports": ("1/1/3", "1/1/4"),
        "lag_name": "LAG2",
        "vlan_default": 20,
        "subnet_prefix": "10.0.20",
        "ext_base": 2001,
        "seat_count": 14,
        "staff_count": 10,
        "zones": [
            ("工作區 B1", "範例部門 C", ["專員", "主任", "顧問"], 10),
            ("工作區 B2", "範例部門 D", ["專員", "經理", "助理"], 50),
        ],
    },
]


def _seat_coordinates(seat_count: int) -> list[tuple[float, float, str]]:
    """產生通用展示區域的座位百分比座標（2 排 × 6 桌 + 會議室 + 公共設備）。"""
    coords: list[tuple[float, float, str]] = []
    desk_slots = seat_count - 2
    row_ys = [24.0, 42.0, 64.0, 78.0]
    cols_per_row = 6
    x_start, x_end = 10.0, 60.0
    x_step = (x_end - x_start) / (cols_per_row - 1)

    idx = 0
    for y in row_ys:
        for c_i in range(cols_per_row):
            if idx >= desk_slots:
                break
            coords.append((round(x_start + c_i * x_step, 1), y, "workstation"))
            idx += 1

    coords.append((82.5, 23.5, "meeting"))
    coords.append((82.5, 50.0, "printer"))
    return coords


def build_seed_dataset() -> dict[str, list[dict[str, Any]]]:
    """回傳去識別化之通用展示種子資料。"""
    now = _iso_offset(0)

    floorplans: list[dict[str, Any]] = []
    devices: list[dict[str, Any]] = []
    patch_panels: list[dict[str, Any]] = []
    seats: list[dict[str, Any]] = []
    employees: list[dict[str, Any]] = []
    active_bindings: list[dict[str, Any]] = []
    device_history: list[dict[str, Any]] = []
    audit_logs: list[dict[str, Any]] = []

    for u in DEMO_UNITS:
        floorplans.append(
            {
                "floor": u["floor"],
                "building_floor": u["building_floor"],
                "unit_code": u["unit_code"],
                "display_name": u["display_name"],
                "dept_summary": u["dept_summary"],
                "rack_count": u["rack_count"],
                "idf_room": u["idf_room"],
                "image_url": None,
                "width_px": 1200,
                "height_px": 720,
                "updated_at": now,
            }
        )

    # 通用核心網路設備
    devices.extend(
        [
            {
                "switch_id": "FW-EDGE-01",
                "hostname": "fw-edge-01.example.local",
                "mgmt_ip": "10.0.254.254",
                "vendor": "Enterprise Firewall",
                "model": "Next-Gen Edge Firewall (Demo)",
                "os_version": "Firewall OS",
                "port_count": 8,
                "uplink_count": 2,
                "port_speed_spec": "10G SFP+",
                "poe_capable": 0,
                "device_role": "firewall",
                "floor": "Area-A",
                "idf_room": "MDF-Room-A",
                "rack_name": "Rack-01 (網路機櫃)",
                "rack_unit": "U42",
                "parent_device_id": None,
                "uplink_port": "eth1/1",
                "parent_port": "WAN-01",
                "device_status": "up",
                "cpu_pct": 21.0,
                "mem_pct": 38.0,
                "pos_x": None,
                "pos_y": None,
                "connected_clients": 0,
                "zabbix_host_id": "10001",
            },
            {
                "switch_id": "SW-CORE-01",
                "hostname": "sw-core-01.example.local",
                "mgmt_ip": "10.0.254.1",
                "vendor": "Managed Switch",
                "model": "Core Switch 24P 10G SFP+ (Demo)",
                "os_version": "Switch OS",
                "port_count": 24,
                "uplink_count": 4,
                "port_speed_spec": "10G SFP+",
                "poe_capable": 0,
                "device_role": "core_switch",
                "floor": "Area-A",
                "idf_room": "MDF-Room-A",
                "rack_name": "Rack-01 (網路機櫃)",
                "rack_unit": "U40",
                "parent_device_id": "FW-EDGE-01",
                "uplink_port": "1/1/15-16",
                "parent_port": "ae1",
                "device_status": "up",
                "cpu_pct": 16.5,
                "mem_pct": 34.2,
                "pos_x": None,
                "pos_y": None,
                "connected_clients": 0,
                "zabbix_host_id": "10002",
            },
        ]
    )

    core_port_map: dict[str, dict[str, Any]] = {}
    for p in range(1, 29):
        is_qsfp = p > 24
        port_name = f"1/1/{p}"
        core_port_map[port_name] = {
            "switch_id": "SW-CORE-01",
            "switch_port": port_name,
            "port_role": "uplink" if is_qsfp else "trunk",
            "port_description": "40/100G Uplink Reserved" if is_qsfp else "10G SFP+ Available",
            "mac_address": None,
            "mac_vendor": None,
            "ip_address": None,
            "dhcp_hostname": None,
            "vlan": 1,
            "admin_status": "up",
            "port_status": "down",
            "speed_mbps": "auto",
            "rx_mbps": 0.0,
            "tx_mbps": 0.0,
            "utilization_pct": 0.0,
            "packet_loss_pct": 0.0,
            "crc_errors": 0,
            "lldp_device_type": None,
            "lldp_neighbor": None,
            "poe_status": "n/a",
            "poe_watts": 0.0,
            "quarantined": 0,
            "anomaly_flag": 0,
            "anomaly_reason": None,
            "last_seen": now,
        }

    for idx, p_num in enumerate((15, 16), start=1):
        core_port_map[f"1/1/{p_num}"].update(
            {
                "port_role": "uplink",
                "port_description": f"AE1 -> FW-EDGE-01 (eth1/{6+idx})",
                "mac_address": f"02:00:5e:00:01:0{idx}",
                "mac_vendor": "Firewall Vendor",
                "ip_address": "10.0.254.254",
                "dhcp_hostname": "fw-edge-01.example.local",
                "vlan": 254,
                "port_status": "up",
                "speed_mbps": "10G",
                "rx_mbps": 980.0 if idx == 1 else 820.0,
                "tx_mbps": 620.0 if idx == 1 else 510.0,
                "utilization_pct": 16.0 if idx == 1 else 13.3,
                "packet_loss_pct": 0.0,
                "lldp_device_type": "Firewall",
                "lldp_neighbor": "fw-edge-01.example.local",
            }
        )

    # 通用基礎服務主機範例
    server_specs = [
        ("SRV-DIR-01", "dir-01.example.local", "10.0.100.10", "Enterprise Server", "AD / DHCP / DNS Service", "Area-A", "MDF-Room-A", "Rack-02 (伺服器機櫃)", "U36", "SW-CORE-01", "1/1/17", "02:00:5e:10:00:10", 24.0, 48.0, 420.0, 310.0, 7.3, "10101"),
        ("SRV-NMS-01", "nms-01.example.local", "10.0.100.21", "Monitoring Server", "NMS Monitoring (SNMP / API)", "Area-A", "MDF-Room-A", "Rack-02 (伺服器機櫃)", "U34", "SW-CORE-01", "1/1/18", "02:00:5e:10:00:21", 22.5, 52.0, 310.0, 140.0, 4.5, "10102"),
        ("SRV-LOG-01", "log-01.example.local", "10.0.100.22", "Log Server", "Syslog / GELF Collector", "Area-A", "MDF-Room-A", "Rack-02 (伺服器機櫃)", "U32", "SW-CORE-01", "1/1/19", "02:00:5e:10:00:22", 29.0, 58.0, 520.0, 110.0, 6.3, "10103"),
    ]
    for (
        sid, host, ip, model, os_ver, fl, idf, rack, ru, parent_sw, parent_port, mac,
        cpu, mem, rx, tx, util, zbx_id
    ) in server_specs:
        devices.append(
            {
                "switch_id": sid,
                "hostname": host,
                "mgmt_ip": ip,
                "vendor": "Server",
                "model": model,
                "os_version": os_ver,
                "port_count": 2,
                "uplink_count": 0,
                "port_speed_spec": "10G SFP+",
                "poe_capable": 0,
                "device_role": "server",
                "floor": fl,
                "idf_room": idf,
                "rack_name": rack,
                "rack_unit": ru,
                "parent_device_id": parent_sw,
                "uplink_port": "NIC-01",
                "parent_port": parent_port,
                "device_status": "up",
                "cpu_pct": cpu,
                "mem_pct": mem,
                "pos_x": None,
                "pos_y": None,
                "connected_clients": 0,
                "zabbix_host_id": zbx_id,
            }
        )
        core_port_map[parent_port].update(
            {
                "port_role": "server",
                "port_description": f"{sid} ({os_ver})",
                "mac_address": mac,
                "mac_vendor": "Server NIC",
                "ip_address": ip,
                "dhcp_hostname": host,
                "vlan": 100,
                "port_status": "up",
                "speed_mbps": "10G",
                "rx_mbps": rx,
                "tx_mbps": tx,
                "utilization_pct": util,
                "lldp_device_type": "Server",
                "lldp_neighbor": host,
            }
        )

    # Firewall ports
    for idx, (pname, desc, role, peer_ip, peer_host, rx, tx, util) in enumerate(
        [
            ("eth1/1", "WAN Primary Link", "uplink", "192.0.2.1", "isp-gw-primary", 310.0, 120.0, 43.0),
            ("eth1/2", "WAN Backup Link", "uplink", "198.51.100.1", "isp-gw-backup", 24.0, 12.0, 7.2),
            ("eth1/7", "AE1 Member 1 -> SW-CORE-01:1/1/15", "trunk", "10.0.254.1", "sw-core-01.example.local", 620.0, 980.0, 16.0),
            ("eth1/8", "AE1 Member 2 -> SW-CORE-01:1/1/16", "trunk", "10.0.254.1", "sw-core-01.example.local", 510.0, 820.0, 13.3),
        ],
        start=1,
    ):
        active_bindings.append(
            {
                "switch_id": "FW-EDGE-01",
                "switch_port": pname,
                "port_role": role,
                "port_description": desc,
                "mac_address": f"02:00:5e:00:02:0{idx}",
                "mac_vendor": "Firewall Vendor",
                "ip_address": peer_ip,
                "dhcp_hostname": peer_host,
                "vlan": 254,
                "admin_status": "up",
                "port_status": "up",
                "speed_mbps": "10G" if "AE1" in desc else "1000M",
                "rx_mbps": rx,
                "tx_mbps": tx,
                "utilization_pct": util,
                "packet_loss_pct": 0.0,
                "crc_errors": 0,
                "lldp_device_type": "Core Switch" if "CORE" in desc else "WAN Gateway",
                "lldp_neighbor": peer_host,
                "poe_status": "n/a",
                "poe_watts": 0.0,
                "quarantined": 0,
                "anomaly_flag": 0,
                "anomaly_reason": None,
                "last_seen": now,
            }
        )

    emp_counter = 1
    ap_ip_counter = 11
    ROGUE_SEATS = {
        "A-S03": ("02:de:ad:be:01:03", "Unknown Vendor", "Unauthorized-Laptop", "MAC 與資產登錄不符，偵測到未授權終端裝置"),
        "B-S07": ("c8:2a:14:00:02:07", "Consumer Switch", "Mini-Switch-Demo", "隔離網段偵測到未授權小型交換器接入"),
    }
    DOWN_SEATS = {"A-S06", "B-S04"}

    for u_idx, u in enumerate(DEMO_UNITS, start=1):
        fl = u["floor"]
        fl_tag = u["unit_code"]
        sw_id = u["switch_id"]
        c_p1, c_p2 = u["core_ports"]

        devices.append(
            {
                "switch_id": sw_id,
                "hostname": f"{sw_id.lower()}.example.local",
                "mgmt_ip": u["switch_ip"],
                "vendor": "Managed Switch",
                "model": "Access Switch 48P PoE+ 4SFP+ (Demo)",
                "os_version": "Switch OS",
                "port_count": 48,
                "uplink_count": 4,
                "port_speed_spec": "1G PoE+",
                "poe_capable": 1,
                "device_role": "access_switch",
                "floor": fl,
                "idf_room": u["idf_room"],
                "rack_name": "Rack-01 (網路機櫃)",
                "rack_unit": "U36" if u_idx == 1 else "U38",
                "parent_device_id": "SW-CORE-01",
                "uplink_port": "1/1/49-50",
                "parent_port": f"{c_p1},{c_p2}",
                "device_status": "degraded" if u_idx == 2 else "up",
                "cpu_pct": 48.0 if u_idx == 2 else 18.5,
                "mem_pct": 55.0 if u_idx == 2 else 36.0,
                "pos_x": None,
                "pos_y": None,
                "connected_clients": 0,
                "zabbix_host_id": str(10010 + u_idx),
            }
        )

        is_congested = u_idx == 2
        for m_i, cp in enumerate((c_p1, c_p2), start=1):
            util = 82.4 if (is_congested and m_i == 1) else (24.5 + u_idx * 4.0)
            pkt_loss = 0.65 if (is_congested and m_i == 1) else 0.0
            core_port_map[cp].update(
                {
                    "port_role": "trunk",
                    "port_description": f"{u['lag_name']} -> {sw_id} (1/1/{48+m_i})",
                    "mac_address": f"02:00:5e:61:0{u_idx}:0{m_i}",
                    "mac_vendor": "Switch Vendor",
                    "ip_address": u["switch_ip"],
                    "dhcp_hostname": f"{sw_id.lower()}.example.local",
                    "vlan": 254,
                    "port_status": "up",
                    "speed_mbps": "10G",
                    "rx_mbps": round(util * 60.0, 1),
                    "tx_mbps": round(util * 40.0, 1),
                    "utilization_pct": util,
                    "packet_loss_pct": pkt_loss,
                    "crc_errors": 9 if (is_congested and m_i == 1) else 0,
                    "lldp_device_type": "Access Switch",
                    "lldp_neighbor": f"{sw_id.lower()}.example.local",
                }
            )

        sw_ports: dict[str, dict[str, Any]] = {}
        for p in range(1, 53):
            is_uplink = p > 48
            pname = f"1/1/{p}"
            if p in (49, 50):
                m_i = 1 if p == 49 else 2
                peer_cp = c_p1 if p == 49 else c_p2
                util = 82.4 if (is_congested and m_i == 1) else (24.5 + u_idx * 4.0)
                pkt_loss = 0.65 if (is_congested and m_i == 1) else 0.0
                sw_ports[pname] = {
                    "switch_id": sw_id,
                    "switch_port": pname,
                    "port_role": "uplink",
                    "port_description": f"Uplink {u['lag_name']} -> SW-CORE-01:{peer_cp}",
                    "mac_address": f"02:00:5e:81:0{u_idx}:0{m_i}",
                    "mac_vendor": "Switch Vendor",
                    "ip_address": "10.0.254.1",
                    "dhcp_hostname": "sw-core-01.example.local",
                    "vlan": 254,
                    "admin_status": "up",
                    "port_status": "up",
                    "speed_mbps": "10G",
                    "rx_mbps": round(util * 40.0, 1),
                    "tx_mbps": round(util * 60.0, 1),
                    "utilization_pct": util,
                    "packet_loss_pct": pkt_loss,
                    "crc_errors": 9 if (is_congested and m_i == 1) else 0,
                    "lldp_device_type": "Core Switch",
                    "lldp_neighbor": "sw-core-01.example.local",
                    "poe_status": "off",
                    "poe_watts": 0.0,
                    "quarantined": 0,
                    "anomaly_flag": 0,
                    "anomaly_reason": "上行鏈路負載偏高 (82.4%) 且封包遺失率 0.65%" if (is_congested and m_i == 1) else None,
                    "last_seen": now,
                }
            else:
                sw_ports[pname] = {
                    "switch_id": sw_id,
                    "switch_port": pname,
                    "port_role": "uplink" if is_uplink else "access",
                    "port_description": "10G SFP+ Spare" if is_uplink else "Unused Access Port",
                    "mac_address": None,
                    "mac_vendor": None,
                    "ip_address": None,
                    "dhcp_hostname": None,
                    "vlan": 254 if is_uplink else 99,
                    "admin_status": "up",
                    "port_status": "down",
                    "speed_mbps": "auto",
                    "rx_mbps": 0.0,
                    "tx_mbps": 0.0,
                    "utilization_pct": 0.0,
                    "packet_loss_pct": 0.0,
                    "crc_errors": 0,
                    "lldp_device_type": None,
                    "lldp_neighbor": None,
                    "poe_status": "off",
                    "poe_watts": 0.0,
                    "quarantined": 0,
                    "anomaly_flag": 0,
                    "anomaly_reason": None,
                    "last_seen": now,
                }

        # 2x Wireless AP demo markers per area
        for ap_n, (ap_x, ap_y, ap_side) in enumerate([(25.0, 32.0, "West"), (52.0, 68.0, "East")], start=1):
            ap_id = f"AP-{fl_tag}-0{ap_n}"
            ap_port = f"1/1/{44 + ap_n}"
            ap_ip = f"10.0.60.{ap_ip_counter}"
            ap_ip_counter += 1
            clients = 10 + u_idx * 3 + ap_n * 2
            poe_w = round(14.5 + ap_n * 1.2, 1)
            devices.append(
                {
                    "switch_id": ap_id,
                    "hostname": f"{ap_id.lower()}.example.local",
                    "mgmt_ip": ap_ip,
                    "vendor": "Wireless AP",
                    "model": "Enterprise Wi-Fi AP (PoE+ Demo)",
                    "os_version": "AP OS",
                    "port_count": 1,
                    "uplink_count": 0,
                    "port_speed_spec": "2.5G PoE+",
                    "poe_capable": 0,
                    "device_role": "wireless_ap",
                    "floor": fl,
                    "idf_room": f"{fl} Ceiling ({ap_side})",
                    "rack_name": "Ceiling Mount",
                    "rack_unit": "—",
                    "parent_device_id": sw_id,
                    "uplink_port": "eth0",
                    "parent_port": ap_port,
                    "device_status": "up",
                    "cpu_pct": 16.0 + ap_n * 3.0,
                    "mem_pct": 40.0 + ap_n * 2.0,
                    "pos_x": ap_x,
                    "pos_y": ap_y,
                    "connected_clients": clients,
                    "zabbix_host_id": str(10200 + u_idx * 10 + ap_n),
                }
            )
            sw_ports[ap_port].update(
                {
                    "port_role": "ap",
                    "port_description": f"{ap_id} (Wireless AP · {ap_side})",
                    "mac_address": f"02:00:5e:ap:0{u_idx}:0{ap_n}".replace("ap", "aa"),
                    "mac_vendor": "Wireless AP",
                    "ip_address": ap_ip,
                    "dhcp_hostname": f"{ap_id.lower()}.example.local",
                    "vlan": 60,
                    "port_status": "up",
                    "speed_mbps": "1000M",
                    "rx_mbps": round(clients * 4.0, 1),
                    "tx_mbps": round(clients * 7.5, 1),
                    "utilization_pct": round(clients * 1.2, 1),
                    "lldp_device_type": "Wireless AP",
                    "lldp_neighbor": f"{ap_id} (Clients: {clients})",
                    "poe_status": "delivering",
                    "poe_watts": poe_w,
                }
            )

        coords = _seat_coordinates(u["seat_count"])
        staff_limit = u["staff_count"]
        desk_count = u["seat_count"] - 2

        for s_idx, (sx, sy, s_type) in enumerate(coords, start=1):
            if s_type == "meeting":
                seat_id = f"{fl_tag}-M01"
                jack_id = f"{fl_tag}-JM01"
                port_num = 43
                pp_pos = "PP2-P19"
                zone_name = f"{fl} 會議室"
            elif s_type == "printer":
                seat_id = f"{fl_tag}-P01"
                jack_id = f"{fl_tag}-JP01"
                port_num = 44
                pp_pos = "PP2-P20"
                zone_name = f"{fl} 公共事務區"
            else:
                seat_id = f"{fl_tag}-S{s_idx:02d}"
                jack_id = f"{fl_tag}-J{s_idx:02d}"
                port_num = s_idx
                pp_pos = f"PP1-P{s_idx:02d}"
                zone_info = u["zones"][0] if s_idx <= (desk_count // 2) else u["zones"][1]
                zone_name = zone_info[0]

            switch_port = f"1/1/{port_num}"
            patch_panels.append(
                {
                    "jack_id": jack_id,
                    "idf_room": u["idf_room"],
                    "rack_name": "Rack-01",
                    "patch_panel_pos": pp_pos,
                    "switch_id": sw_id,
                    "switch_port": switch_port,
                    "notes": f"{fl} {zone_name} ({seat_id})",
                }
            )

            has_employee = s_type == "workstation" and s_idx <= staff_limit
            expected_mac: str | None = None
            seat_vlan = u["vlan_default"]
            subnet = u["subnet_prefix"]

            if s_type == "meeting":
                expected_mac = f"02:00:5e:99:0{u_idx}:43"
                seat_vlan = 20
                subnet = "10.0.20"
            elif s_type == "printer":
                expected_mac = f"02:00:5e:88:0{u_idx}:44"
                seat_vlan = 40
                subnet = "10.0.40"
            elif has_employee:
                expected_mac = f"02:00:5e:0{u_idx}:{s_idx:02x}:a1"
                zone_info = u["zones"][0] if s_idx <= (desk_count // 2) else u["zones"][1]
                seat_vlan = zone_info[3]

            seats.append(
                {
                    "seat_id": seat_id,
                    "floor": fl,
                    "zone": zone_name,
                    "seat_type": s_type if (has_employee or s_type != "workstation") else "vacant",
                    "pos_x": sx,
                    "pos_y": sy,
                    "jack_id": jack_id,
                    "expected_mac": expected_mac,
                    "updated_at": now,
                }
            )

            emp_name: str | None = None
            ext_str: str | None = None
            if has_employee:
                emp_name = f"範例同仁 {fl_tag}{s_idx:02d}"
                emp_id = f"DEMO{100 + emp_counter}"
                zone_info = u["zones"][0] if s_idx <= (desk_count // 2) else u["zones"][1]
                dept = zone_info[1]
                title = zone_info[2][s_idx % len(zone_info[2])]
                ext_str = str(u["ext_base"] + s_idx - 1)
                employees.append(
                    {
                        "emp_id": emp_id,
                        "name": emp_name,
                        "dept": dept,
                        "title": title,
                        "ext_number": ext_str,
                        "email": f"user{emp_counter:02d}@example.local",
                        "ad_account": f"demo\\user{emp_counter:02d}",
                        "seat_id": seat_id,
                        "updated_at": now,
                    }
                )
                emp_counter += 1

            if seat_id in ROGUE_SEATS:
                rmac, rvendor, rhost, rreason = ROGUE_SEATS[seat_id]
                sw_ports[switch_port].update(
                    {
                        "port_role": "access",
                        "port_description": f"{jack_id} / {seat_id} ({emp_name or '空位'})",
                        "mac_address": rmac,
                        "mac_vendor": rvendor,
                        "ip_address": f"{subnet}.{180 + s_idx}",
                        "dhcp_hostname": rhost,
                        "vlan": seat_vlan,
                        "port_status": "up",
                        "speed_mbps": "1000M",
                        "rx_mbps": 28.4,
                        "tx_mbps": 12.1,
                        "utilization_pct": 4.1,
                        "lldp_device_type": "Rogue Device",
                        "lldp_neighbor": rhost,
                        "poe_status": "off",
                        "poe_watts": 0.0,
                        "anomaly_flag": 1,
                        "anomaly_reason": rreason,
                    }
                )
            elif seat_id in DOWN_SEATS:
                sw_ports[switch_port].update(
                    {
                        "port_role": "access",
                        "port_description": f"{jack_id} / {seat_id} ({emp_name or '空位'})",
                        "vlan": seat_vlan,
                        "port_status": "down",
                        "speed_mbps": "auto",
                        "poe_status": "searching",
                        "poe_watts": 0.0,
                        "anomaly_flag": 0,
                        "anomaly_reason": "Port Link Down（終端離線或網路線鬆脫）",
                    }
                )
            elif s_type == "meeting":
                sw_ports[switch_port].update(
                    {
                        "port_role": "access",
                        "port_description": f"{jack_id} / {fl} 會議室話機",
                        "mac_address": expected_mac,
                        "mac_vendor": "IP Phone",
                        "ip_address": f"10.0.20.{50 + u_idx}",
                        "dhcp_hostname": f"CONF-PHONE-{fl_tag}",
                        "vlan": 20,
                        "port_status": "up",
                        "speed_mbps": "1000M",
                        "rx_mbps": 8.4,
                        "tx_mbps": 7.2,
                        "utilization_pct": 1.6,
                        "lldp_device_type": "IP Phone",
                        "lldp_neighbor": f"Conference-Phone ({fl})",
                        "poe_status": "delivering",
                        "poe_watts": 11.2,
                    }
                )
            elif s_type == "printer":
                sw_ports[switch_port].update(
                    {
                        "port_role": "access",
                        "port_description": f"{jack_id} / {fl} 事務機專線",
                        "mac_address": expected_mac,
                        "mac_vendor": "Printer",
                        "ip_address": f"10.0.40.{20 + u_idx}",
                        "dhcp_hostname": f"PRINTER-{fl_tag}",
                        "vlan": 40,
                        "port_status": "up",
                        "speed_mbps": "1000M",
                        "rx_mbps": 2.4,
                        "tx_mbps": 0.9,
                        "utilization_pct": 0.3,
                        "lldp_device_type": "Printer",
                        "lldp_neighbor": f"Network-Printer ({fl})",
                        "poe_status": "off",
                        "poe_watts": 0.0,
                    }
                )
            elif has_employee:
                has_phone = s_idx % 3 != 0
                rx_m = round(10.0 + s_idx * 3.5, 1)
                tx_m = round(4.5 + s_idx * 1.8, 1)
                sw_ports[switch_port].update(
                    {
                        "port_role": "access",
                        "port_description": f"{jack_id} / {seat_id} ({emp_name})",
                        "mac_address": expected_mac,
                        "mac_vendor": "Workstation PC",
                        "ip_address": f"{subnet}.{100 + s_idx}",
                        "dhcp_hostname": f"PC-{fl_tag}-{s_idx:02d}",
                        "vlan": seat_vlan,
                        "port_status": "up",
                        "speed_mbps": "1000M",
                        "rx_mbps": rx_m,
                        "tx_mbps": tx_m,
                        "utilization_pct": round((rx_m + tx_m) / 10.0, 1),
                        "lldp_device_type": "IP Phone + PC" if has_phone else "PC",
                        "lldp_neighbor": f"IP-Phone (Ext {ext_str})" if has_phone else f"PC-{fl_tag}-{s_idx:02d}",
                        "poe_status": "delivering" if has_phone else "off",
                        "poe_watts": 5.2 if has_phone else 0.0,
                    }
                )
            else:
                sw_ports[switch_port].update(
                    {
                        "port_role": "access",
                        "port_description": f"{jack_id} / {seat_id} (預留空位)",
                        "vlan": 99,
                        "port_status": "down",
                        "speed_mbps": "auto",
                        "poe_status": "off",
                        "poe_watts": 0.0,
                    }
                )

        # 示範：偵測到多個 MAC 的疑似下接 Hub / 迷你交換器埠位 (Port 1/1/42)
        if "1/1/42" in sw_ports:
            sw_ports["1/1/42"].update(
                {
                    "port_role": "hub",
                    "port_description": f"{fl} 會議室桌面 Hub（偵測 {2 + u_idx} 筆 MAC）",
                    "mac_address": f"02:00:5e:77:0{u_idx}:42",
                    "mac_vendor": "Desktop Mini-Switch",
                    "ip_address": f"{u['subnet_prefix']}.192",
                    "dhcp_hostname": f"HUB-{fl_tag}-01",
                    "vlan": u["vlan_default"],
                    "port_status": "up",
                    "speed_mbps": "1000M",
                    "rx_mbps": 18.5,
                    "tx_mbps": 11.2,
                    "utilization_pct": 3.0,
                    "mac_count": 2 + u_idx,
                    "lldp_device_type": "Unmanaged Hub",
                    "lldp_neighbor": f"HUB-{fl_tag}-01",
                    "poe_status": "off",
                    "poe_watts": 0.0,
                }
            )

        # 示範：跨交換器 LLDP Trunk 備援互連 (SW-ACC-A1:1/1/48 <-> SW-ACC-B1:1/1/48)
        if "1/1/48" in sw_ports and len(DEMO_UNITS) >= 2:
            peer_sw = DEMO_UNITS[1]["switch_id"] if u_idx == 1 else DEMO_UNITS[0]["switch_id"]
            peer_ip = DEMO_UNITS[1]["switch_ip"] if u_idx == 1 else DEMO_UNITS[0]["switch_ip"]
            sw_ports["1/1/48"].update(
                {
                    "port_role": "trunk",
                    "port_description": f"Trunk -> {peer_sw}:1/1/48 (VLAN 10,20,30,40,60)",
                    "mac_address": f"02:00:5e:88:0{u_idx}:48",
                    "mac_vendor": "Switch Vendor",
                    "ip_address": peer_ip,
                    "dhcp_hostname": f"{peer_sw.lower()}.example.local",
                    "vlan": 254,
                    "tagged_vlans": "10,20,30,40,60,254",
                    "port_status": "up",
                    "speed_mbps": "1000M",
                    "rx_mbps": 42.0,
                    "tx_mbps": 38.0,
                    "utilization_pct": 8.0,
                    "mac_count": 12,
                    "lldp_device_type": "Access Switch",
                    "lldp_neighbor": f"{peer_sw.lower()}.example.local",
                    "lldp_remote_port": "1/1/48",
                    "poe_status": "off",
                    "poe_watts": 0.0,
                }
            )

        # 補齊上行埠的 lldp_remote_port 與 tagged_vlans
        for up_p, cp_port in (("1/1/49", c_p1), ("1/1/50", c_p2)):
            if up_p in sw_ports:
                sw_ports[up_p]["lldp_remote_port"] = cp_port
                sw_ports[up_p]["tagged_vlans"] = "10,20,30,40,60,254"
                sw_ports[up_p]["mac_count"] = 24
            if cp_port in core_port_map:
                core_port_map[cp_port]["lldp_remote_port"] = up_p
                core_port_map[cp_port]["tagged_vlans"] = "10,20,30,40,60,254"
                core_port_map[cp_port]["mac_count"] = 24

        # 確保每列欄位一致（供 _insert_rows 批量插入）
        for row in sw_ports.values():
            row.setdefault("lldp_remote_port", None)
            row.setdefault("mac_count", 1 if row.get("mac_address") else 0)
            row.setdefault("tagged_vlans", None)

        active_bindings.extend(sw_ports.values())

    for row in core_port_map.values():
        row.setdefault("lldp_remote_port", None)
        row.setdefault("mac_count", 1 if row.get("mac_address") else 0)
        row.setdefault("tagged_vlans", None)
    for row in active_bindings:
        row.setdefault("lldp_remote_port", None)
        row.setdefault("mac_count", 1 if row.get("mac_address") else 0)
        row.setdefault("tagged_vlans", None)

    active_bindings.extend(core_port_map.values())

    device_history.extend(
        [
            {
                "event_type": "rogue_detected",
                "seat_id": "B-S07",
                "switch_id": "SW-ACC-B1",
                "switch_port": "1/1/7",
                "mac_address": "c8:2a:14:00:02:07",
                "ip_address": "10.0.20.187",
                "old_value": "02:00:5e:02:07:a1",
                "new_value": "c8:2a:14:00:02:07 (Mini-Switch-Demo)",
                "detail": "範例區域 B 座位 B-S07 偵測到未授權小型交換器接入",
                "created_at": _iso_offset(15),
            },
            {
                "event_type": "rogue_detected",
                "seat_id": "A-S03",
                "switch_id": "SW-ACC-A1",
                "switch_port": "1/1/3",
                "mac_address": "02:de:ad:be:01:03",
                "ip_address": "10.0.10.183",
                "old_value": "02:00:5e:01:03:a1",
                "new_value": "02:de:ad:be:01:03 (Unauthorized-Laptop)",
                "detail": "範例區域 A 座位 A-S03 偵測到未登錄終端裝置 MAC",
                "created_at": _iso_offset(35),
            },
            {
                "event_type": "ip_change",
                "seat_id": "A-S02",
                "switch_id": "SW-ACC-A1",
                "switch_port": "1/1/2",
                "mac_address": "02:00:5e:01:02:a1",
                "ip_address": "10.0.10.102",
                "old_value": "10.0.10.145",
                "new_value": "10.0.10.102 (DHCP)",
                "detail": "DHCP 租約更新配發新 IP 位址",
                "created_at": _iso_offset(90),
            },
            {
                "event_type": "link_down",
                "seat_id": "A-S06",
                "switch_id": "SW-ACC-A1",
                "switch_port": "1/1/6",
                "mac_address": "02:00:5e:01:06:a1",
                "ip_address": None,
                "old_value": "up (1000M)",
                "new_value": "down",
                "detail": "SNMP/LLDP 偵測到 Port 1/1/6 離線",
                "created_at": _iso_offset(120),
            },
        ]
    )

    audit_logs.extend(
        [
            {
                "event_type": "scan",
                "operator": "scheduler",
                "target_ref": "ALL",
                "detail": "完成範例拓撲自動探索（Demo Mock 模式）",
                "severity": "info",
                "graylog_sent": 1,
                "created_at": _iso_offset(5),
            },
            {
                "event_type": "traffic_alert",
                "operator": "nms-sync",
                "target_ref": "SW-ACC-B1:1/1/49",
                "detail": "監控預警：上行鏈路 1/1/49 頻寬使用率達 82.4%，封包遺失率 0.65%",
                "severity": "warning",
                "graylog_sent": 1,
                "created_at": _iso_offset(10),
            },
            {
                "event_type": "rogue_alert",
                "operator": "scheduler",
                "target_ref": "SW-ACC-B1:1/1/7",
                "detail": "資安告警：座位 B-S07 偵測到未授權裝置接入",
                "severity": "critical",
                "graylog_sent": 1,
                "created_at": _iso_offset(15),
            },
        ]
    )

    # 為每台基礎網路設備與伺服器補上通用範例序號、購買日期與維護合約到期日
    today = datetime.now(timezone.utc).date()
    contract_offsets = {
        "FW-EDGE-01": (-12, "範例資安維護商 A", "MA-FW-2024-01", "2023-06-15"),
        "SW-CORE-01": (24, "範例網路維運商 B", "MA-SW-2024-02", "2023-08-01"),
        "SRV-DIR-01": (45, "範例系統整合商 C", "MA-SRV-2024-03", "2023-10-10"),
        "SRV-NMS-01": (210, "範例系統整合商 C", "MA-SRV-2025-04", "2024-03-20"),
        "SRV-LOG-01": (285, "範例系統整合商 C", "MA-SRV-2025-05", "2024-05-12"),
        "SW-ACC-A1": (360, "範例網路維運商 B", "MA-SW-2025-06", "2024-07-01"),
        "SW-ACC-B1": (410, "範例網路維運商 B", "MA-SW-2025-07", "2024-07-01"),
    }
    for d_idx, dev in enumerate(devices, start=1):
        sid = dev["switch_id"]
        days_left, m_vendor, m_no, p_date = contract_offsets.get(
            sid, (300 + d_idx * 15, "範例硬體維護商 B", f"MA-DEV-2025-{d_idx:02d}", "2024-09-01")
        )
        m_exp = (today + timedelta(days=days_left)).isoformat()
        w_exp = (today + timedelta(days=max(days_left, 180))).isoformat()
        dev["serial_number"] = f"SN-DEMO-{sid.replace('-', '')}-{1000 + d_idx}"
        dev["asset_tag"] = f"IT-INFRA-{d_idx:04d}"
        dev["purchase_date"] = p_date
        dev["warranty_expiry"] = w_exp
        dev["maintenance_vendor"] = m_vendor
        dev["maintenance_contract_no"] = m_no
        dev["maintenance_expiry"] = m_exp

    # 建立 Client 端電腦資產清單（型號、序號、CPU、RAM、HDD/SSD 與硬碟 S.M.A.R.T. 健康度）
    client_assets: list[dict[str, Any]] = []
    pc_profiles = [
        ("Business Desktop Pro", "Desktop-M700", "Intel Core i5-13500", 14, 16, "512GB NVMe SSD", "NVMe M.2 512GB", "NVMe SSD", "Windows 11 Pro 24H2"),
        ("Workstation Tower", "Workstation-W300", "Intel Core i7-13700", 16, 32, "1TB NVMe SSD", "NVMe PCIe4 1TB", "NVMe SSD", "Windows 11 Pro 24H2"),
        ("Enterprise Laptop", "Book-E14 Gen5", "Intel Core i5-1340P", 12, 16, "512GB NVMe SSD", "NVMe M.2 512GB", "NVMe SSD", "Windows 11 Pro 24H2"),
        ("Standard Office PC", "Desktop-S500", "Intel Core i5-12400", 6, 16, "512GB SATA SSD + 1TB HDD", "SATA SSD 512GB / 1TB HDD", "SATA SSD", "Windows 11 Pro 23H2"),
    ]
    binding_by_seat = {
        (b["switch_id"], b["switch_port"]): b for b in active_bindings
    }
    emp_by_seat = {e["seat_id"]: e for e in employees}
    c_idx = 1
    for seat in seats:
        emp = emp_by_seat.get(seat["seat_id"])
        if not emp:
            continue
        pp = next((p for p in patch_panels if p["jack_id"] == seat["jack_id"]), None)
        bnd = binding_by_seat.get((pp["switch_id"], pp["switch_port"])) if pp else None
        prof = pc_profiles[(c_idx - 1) % len(pc_profiles)]
        mfr, mdl, cpu, cores, ram, stor, d_mdl, d_type, os_n = prof

        # 預置 1 台硬碟危險 (Critical) 與 2 台硬碟預警 (Warning) 方便驗證硬碟健康度監控
        if seat["seat_id"] == "A-S04":
            d_st, d_pct, d_temp, d_bad, d_hrs = "critical", 18, 56, 14, 24820
            d_det = "SMART 危險預警：剩餘壽命僅 18%、偵測到 14 個重映射磁區且溫度偏高，建議立即備份並更換硬碟"
        elif seat["seat_id"] in ("A-S08", "B-S05"):
            d_st, d_pct, d_temp, d_bad, d_hrs = "warning", 42, 51, 3, 18450
            d_det = "SMART 注意預警：硬碟磨損率升高（剩餘 42%）且有 3 筆讀寫重試錯誤，建議排程預防性更換"
        else:
            d_st = "healthy"
            d_pct = max(78, 99 - (c_idx % 14))
            d_temp = 33 + (c_idx % 9)
            d_bad = 0
            d_hrs = 2400 + c_idx * 410
            d_det = "SMART 狀態正常 (Healthy)"

        asset_id = f"PC-{seat['seat_id']}"
        client_assets.append(
            {
                "asset_id": asset_id,
                "hostname": (bnd.get("dhcp_hostname") if bnd and bnd.get("dhcp_hostname") else asset_id),
                "seat_id": seat["seat_id"],
                "floor": seat["floor"],
                "emp_name": emp["name"],
                "dept": emp["dept"],
                "mac_address": seat["expected_mac"],
                "ip_address": bnd.get("ip_address") if bnd else None,
                "manufacturer": mfr,
                "model": mdl,
                "serial_number": f"PC-SN-{20240000 + c_idx}",
                "asset_tag": f"IT-PC-{c_idx:04d}",
                "os_name": os_n,
                "cpu_model": cpu,
                "cpu_cores": cores,
                "ram_gb": ram,
                "storage_summary": stor,
                "disk_model": d_mdl,
                "disk_type": d_type,
                "disk_health_status": d_st,
                "disk_health_pct": d_pct,
                "disk_temp_c": d_temp,
                "disk_bad_sectors": d_bad,
                "disk_power_on_hours": d_hrs,
                "disk_detail": d_det,
                "purchase_date": "2023-05-15" if d_st != "healthy" else "2024-04-10",
                "warranty_expiry": "2026-05-15" if d_st != "healthy" else "2027-04-10",
                "report_source": "powershell_gpo" if c_idx % 2 == 1 else "zabbix_agent2",
                "last_reported_at": _iso_offset(c_idx * 2),
            }
        )
        c_idx += 1

    system_settings = [
        {"setting_key": "auto_block_rogue", "setting_value": "false", "updated_at": now},
        {"setting_key": "quarantine_vlan", "setting_value": "999", "updated_at": now},
        {"setting_key": "traffic_warn_pct", "setting_value": "75", "updated_at": now},
        {"setting_key": "packet_loss_warn_pct", "setting_value": "0.5", "updated_at": now},
        {"setting_key": "contract_warn_days", "setting_value": "60", "updated_at": now},
        {"setting_key": "graylog_enabled", "setting_value": "true", "updated_at": now},
        {"setting_key": "zabbix_enabled", "setting_value": "true", "updated_at": now},
    ]

    return {
        "floorplans": floorplans,
        "network_devices": devices,
        "patch_panels": patch_panels,
        "seats": seats,
        "employees": employees,
        "client_assets": client_assets,
        "active_bindings": active_bindings,
        "device_history": device_history,
        "audit_logs": audit_logs,
        "system_settings": system_settings,
    }


def _sql_lit(val: Any) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return "TRUE" if val else "FALSE"
    if isinstance(val, (int, float)):
        return str(val)
    s = str(val).replace("'", "''")
    return f"'{s}'"


def generate_postgres_seed_sql() -> str:
    """產出通用範例 PostgreSQL db/seed.sql（不含任何實體單位資訊）。"""
    ds = build_seed_dataset()
    lines = [
        "-- =============================================================================",
        "-- NetSeat Map: 通用範例初始資料 (Demo Seed — 不含任何實際環境資訊)",
        "-- =============================================================================",
        "",
    ]
    bool_cols = {"poe_capable", "quarantined", "anomaly_flag", "graylog_sent"}
    conflict_keys = {
        "floorplans": "(floor)",
        "network_devices": "(switch_id)",
        "patch_panels": "(jack_id)",
        "seats": "(seat_id)",
        "employees": "(emp_id)",
        "client_assets": "(asset_id)",
        "active_bindings": "(switch_id, switch_port)",
        "system_settings": "(setting_key)",
    }
    for table in (
        "floorplans",
        "network_devices",
        "patch_panels",
        "seats",
        "employees",
        "client_assets",
        "active_bindings",
        "device_history",
        "audit_logs",
        "system_settings",
    ):
        rows = ds[table]
        if not rows:
            continue
        cols = list(rows[0].keys())
        col_list = ", ".join(cols)
        lines.append(f"-- {table} ({len(rows)} rows)")
        for r in rows:
            vals = []
            for c in cols:
                v = r[c]
                if c in bool_cols and isinstance(v, int):
                    v = bool(v)
                vals.append(_sql_lit(v))
            conflict = f" ON CONFLICT {conflict_keys[table]} DO NOTHING" if table in conflict_keys else ""
            lines.append(f"INSERT INTO {table} ({col_list}) VALUES ({', '.join(vals)}){conflict};")
        lines.append("")
    return "\n".join(lines)
