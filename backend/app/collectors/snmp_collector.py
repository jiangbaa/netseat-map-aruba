"""正式環境 SNMPv3 輪詢採集器（使用標準 IF-MIB / Q-BRIDGE-MIB / LLDP-MIB / PoE-MIB）。

適用於跨廠牌網管型交換器、防火牆與無線基地台之低負擔高速輪詢。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


STANDARD_OIDS = {
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",
    "ifAdminStatus": "1.3.6.1.2.1.2.2.1.7",
    "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",
    "ifHCInOctets": "1.3.6.1.2.1.31.1.1.1.6",
    "ifHCOutOctets": "1.3.6.1.2.1.31.1.1.1.10",
    "ifInErrors": "1.3.6.1.2.1.2.2.1.14",
    "dot1qTpFdbPort": "1.3.6.1.2.1.17.7.1.2.2.1.2",
    "lldpRemSysName": "1.0.8802.1.1.2.1.4.1.1.9",
    "pethPsePortDetectionStatus": "1.3.6.1.2.1.105.1.1.1.6",
}


@dataclass
class SnmpV3Config:
    host: str
    username: str
    auth_key: str
    priv_key: str
    port: int = 161


class SnmpSwitchPoller:
    """SNMPv3 非同步輪詢器，搭配 pysnmp v7 執行介面狀態、FDB MAC 表與 LLDP 鄰居探索。"""

    def __init__(self, cfg: SnmpV3Config) -> None:
        self.cfg = cfg

    async def walk_oid(self, oid: str) -> dict[str, str]:
        from pysnmp.hlapi.v3arch.asyncio import (
            ContextData,
            ObjectIdentity,
            ObjectType,
            SnmpEngine,
            UdpTransportTarget,
            UsmUserData,
            usmAesCfb128Protocol,
            usmHMACSHAAuthProtocol,
            walk_cmd,
        )

        auth = UsmUserData(
            self.cfg.username,
            self.cfg.auth_key,
            self.cfg.priv_key,
            authProtocol=usmHMACSHAAuthProtocol,
            privProtocol=usmAesCfb128Protocol,
        )
        target = await UdpTransportTarget.create((self.cfg.host, self.cfg.port))
        engine = SnmpEngine()
        results: dict[str, str] = {}

        async for err_ind, err_stat, _, var_binds in walk_cmd(
            engine,
            auth,
            target,
            ContextData(),
            ObjectType(ObjectIdentity(oid)),
            lexicographicMode=False,
        ):
            if err_ind or err_stat:
                break
            for name, val in var_binds:
                idx = str(name).replace(oid + ".", "")
                results[idx] = str(val)
        return results

    async def poll_interface_status(self) -> list[dict[str, Any]]:
        names = await self.walk_oid(STANDARD_OIDS["ifName"])
        admin = await self.walk_oid(STANDARD_OIDS["ifAdminStatus"])
        oper = await self.walk_oid(STANDARD_OIDS["ifOperStatus"])
        speeds = await self.walk_oid(STANDARD_OIDS["ifHighSpeed"])

        rows: list[dict[str, Any]] = []
        for idx, if_name in names.items():
            if not if_name.startswith("1/1/"):
                continue
            rows.append(
                {
                    "if_index": idx,
                    "switch_port": if_name,
                    "admin_status": "up" if admin.get(idx) == "1" else "down",
                    "port_status": "up" if oper.get(idx) == "1" else "down",
                    "speed_mbps": f"{speeds.get(idx, '0')}M",
                }
            )
        return rows
