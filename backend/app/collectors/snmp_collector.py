"""正式環境 SNMPv3 輪詢採集器範本（使用標準 IF-MIB / Q-BRIDGE-MIB / LLDP-MIB）。

適用於每 5 分鐘高頻輪詢 Port Up/Down、介面速率與錯誤計數，降低交換器 SSH 連線負擔。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


# 標準網路設備 SNMP OID 對照表（跨廠牌通用）
STANDARD_OIDS = {
    "ifName": "1.3.6.1.2.1.31.1.1.1.1",           # 介面名稱 (如 1/1/1, Gi1/0/1)
    "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",        # 1=up, 2=down
    "ifHighSpeed": "1.3.6.1.2.1.31.1.1.1.15",     # 速率 (Mbps)
    "dot1qTpFdbPort": "1.3.6.1.2.1.17.7.1.2.2.1.2",  # VLAN + MAC -> Bridge Port
    "lldpRemSysName": "1.0.8802.1.1.2.1.4.1.1.9",    # LLDP 鄰居主機名稱
    "pethPsePortDetectionStatus": "1.3.6.1.2.1.105.1.1.1.6",  # PoE 供電狀態 (3=delivering)
}


@dataclass
class SnmpV3Config:
    host: str
    username: str
    auth_key: str
    priv_key: str
    port: int = 161


class SnmpSwitchPoller:
    """SNMPv3 輪詢範本，正式環境搭配 pysnmp 執行高速非同步狀態同步。"""

    def __init__(self, cfg: SnmpV3Config) -> None:
        self.cfg = cfg

    async def poll_interface_status(self) -> list[dict[str, Any]]:
        """範例框架：部署至正式環境後取消下方註解即可連線實機 SNMPv3。"""
        # ------------------------------------------------------------------
        # 正式環境範例程式碼 (pysnmp v7 asyncio):
        #
        # from pysnmp.hlapi.v3arch.asyncio import (
        #     SnmpEngine, UsmUserData, UdpTransportTarget, ContextData,
        #     ObjectType, ObjectIdentity, walk_cmd, usmHMACSHAAuthProtocol, usmAesCfb128Protocol
        # )
        # auth = UsmUserData(
        #     self.cfg.username, self.cfg.auth_key, self.cfg.priv_key,
        #     authProtocol=usmHMACSHAAuthProtocol, privProtocol=usmAesCfb128Protocol
        # )
        # target = await UdpTransportTarget.create((self.cfg.host, self.cfg.port))
        # async for err_ind, err_stat, _, var_binds in walk_cmd(
        #     SnmpEngine(), auth, target, ContextData(),
        #     ObjectType(ObjectIdentity(STANDARD_OIDS["ifOperStatus"]))
        # ):
        #     ...
        # ------------------------------------------------------------------
        raise NotImplementedError(
            "SNMPv3 輪詢器目前為範本狀態；請於正式環境啟用 pysnmp 並填入 SNMPv3 憑證。"
        )
