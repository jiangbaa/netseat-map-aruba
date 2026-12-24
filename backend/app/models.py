"""FastAPI 請求與回應資料模型 (Pydantic v2)。"""

from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field


class SeatUpdateRequest(BaseModel):
    pos_x: Optional[float] = Field(None, ge=0, le=100, description="平面圖相對 X% 座標")
    pos_y: Optional[float] = Field(None, ge=0, le=100, description="平面圖相對 Y% 座標")
    zone: Optional[str] = None
    seat_type: Optional[str] = None
    jack_id: Optional[str] = None
    patch_panel_pos: Optional[str] = None
    switch_id: Optional[str] = None
    switch_port: Optional[str] = None
    expected_mac: Optional[str] = None
    emp_id: Optional[str] = None
    emp_name: Optional[str] = None
    dept: Optional[str] = None
    title: Optional[str] = None
    ext_number: Optional[str] = None


class SeatCreateRequest(BaseModel):
    seat_id: str = Field(..., min_length=2, max_length=32)
    floor: str = Field(..., min_length=1, max_length=16)
    zone: str = "新增區域"
    seat_type: str = "workstation"
    pos_x: float = Field(..., ge=0, le=100)
    pos_y: float = Field(..., ge=0, le=100)
    jack_id: Optional[str] = None
    switch_id: Optional[str] = None
    switch_port: Optional[str] = None
    patch_panel_pos: Optional[str] = None
    expected_mac: Optional[str] = None


class VlanChangeRequest(BaseModel):
    vlan: int = Field(..., ge=1, le=4094, description="目標 VLAN ID")
    operator: str = Field(default="it-admin", description="執行人員帳號")
    reason: Optional[str] = Field(default=None, description="異動原因")


class PoeBounceRequest(BaseModel):
    operator: str = Field(default="it-admin", description="執行人員帳號")
    reason: Optional[str] = Field(default="重啟 IP Phone / 無線 AP PoE 供電")


class PortAdminStateRequest(BaseModel):
    enabled: bool = Field(..., description="true=啟用(no shutdown), false=停用(shutdown)")
    operator: str = Field(default="it-admin")
    reason: Optional[str] = Field(default=None)


class PortQuarantineRequest(BaseModel):
    quarantine: bool = Field(..., description="true=阻斷/隔離至 Quarantine VLAN, false=解除隔離")
    mode: str = Field(default="shutdown", description="shutdown | quarantine_vlan")
    operator: str = Field(default="it-admin")
    reason: Optional[str] = Field(default="非法設備自動阻斷/資安隔離")


class DeviceStatusSimRequest(BaseModel):
    status: str = Field(..., description="up | down | degraded")
    operator: str = Field(default="it-admin")


class TriggerScanRequest(BaseModel):
    simulate_event: bool = Field(
        default=True,
        description="在 Mock 模式下，是否模擬網路狀態異動事件以驗證動態拓撲與歷史軌跡",
    )
    operator: str = Field(default="it-admin")


class SystemSettingsUpdateRequest(BaseModel):
    auto_block_rogue: Optional[bool] = None
    quarantine_vlan: Optional[int] = Field(None, ge=1, le=4094)
    traffic_warn_pct: Optional[float] = Field(None, ge=10, le=100)
    packet_loss_warn_pct: Optional[float] = Field(None, ge=0.0, le=50.0)
    contract_warn_days: Optional[int] = Field(None, ge=7, le=365)
    graylog_enabled: Optional[bool] = None
    zabbix_enabled: Optional[bool] = None


class InfraAssetUpdateRequest(BaseModel):
    serial_number: Optional[str] = None
    asset_tag: Optional[str] = None
    purchase_date: Optional[str] = None
    warranty_expiry: Optional[str] = None
    maintenance_vendor: Optional[str] = None
    maintenance_contract_no: Optional[str] = None
    maintenance_expiry: Optional[str] = None
    snmp_version: Optional[str] = None
    snmp_community: Optional[str] = None


class ClientReportRequest(BaseModel):
    asset_id: Optional[str] = None
    hostname: str = Field(..., min_length=1, max_length=128)
    seat_id: Optional[str] = None
    mac_address: Optional[str] = None
    ip_address: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    serial_number: Optional[str] = None
    asset_tag: Optional[str] = None
    os_name: Optional[str] = None
    cpu_model: Optional[str] = None
    cpu_cores: Optional[int] = None
    ram_gb: Optional[int] = None
    storage_summary: Optional[str] = None
    disk_model: Optional[str] = None
    disk_type: Optional[str] = "NVMe SSD"
    disk_health_status: str = Field(default="healthy", description="healthy | warning | critical | unknown")
    disk_health_pct: int = Field(default=100, ge=0, le=100)
    disk_temp_c: Optional[int] = None
    disk_bad_sectors: int = Field(default=0, ge=0)
    disk_power_on_hours: int = Field(default=0, ge=0)
    disk_detail: Optional[str] = None
    purchase_date: Optional[str] = None
    warranty_expiry: Optional[str] = None
    report_source: str = Field(default="powershell_gpo")


class DeviceCreateRequest(BaseModel):
    switch_id: str = Field(..., min_length=2, max_length=40)
    hostname: Optional[str] = None
    mgmt_ip: str = Field(..., min_length=7, max_length=45)
    vendor: str = Field(default="aruba_aoscx", max_length=64)
    model: str = Field(default="Managed Switch", max_length=140)
    device_role: str = Field(default="access_switch", description="firewall | core_switch | access_switch | wireless_ap | server")
    floor: Optional[str] = None
    idf_room: Optional[str] = None
    rack_name: Optional[str] = "Rack-01"
    rack_unit: Optional[str] = "U1"
    port_count: int = Field(default=48, ge=1, le=128)
    uplink_count: int = Field(default=4, ge=0, le=32)
    poe_capable: bool = True
    parent_device_id: Optional[str] = None
    parent_port: Optional[str] = None
    serial_number: Optional[str] = None
    purchase_date: Optional[str] = None
    maintenance_expiry: Optional[str] = None
    snmp_version: Optional[str] = None
    snmp_community: Optional[str] = None
    ap_vlan: Optional[int] = None
    ap_mac: Optional[str] = None


class ApLedControlRequest(BaseModel):
    mode: str = Field(..., description="normal | blink | off")
    operator: str = Field(default="it-admin")
    host: Optional[str] = Field(default=None, description="可覆寫單台 AP 管理 IP（若未填則採用資料庫 IP）")
    port: int = Field(default=22, ge=1, le=65535)
    username: Optional[str] = Field(default=None, description="獨立登入單台 AP 之 SSH 帳號（留空則使用 .env 預設）")
    password: Optional[str] = Field(default=None, description="獨立登入單台 AP 之 SSH 密碼（留空則使用 .env 預設）")


class ApSshExecRequest(BaseModel):
    commands: list[str] = Field(..., min_length=1, description="欲直接登入單台 AP 執行的 CLI 指令清單")
    operator: str = Field(default="it-admin")
    host: Optional[str] = None
    port: int = Field(default=22, ge=1, le=65535)
    username: Optional[str] = None
    password: Optional[str] = None


class WirelessClientTraceRequest(BaseModel):
    mac_address: Optional[str] = Field(default=None, description="欲查詢之終端設備 MAC Address 或 IPv4 位址")
    query: Optional[str] = Field(default=None, description="同 mac_address，支援輸入 MAC Address 或 IPv4 位址")
    scope: str = Field(default="all_aps", description="all_aps | floor | controller | single_ap")
    floor: Optional[str] = Field(default=None, description="指定樓層 / 區域（scope=floor 時生效）")
    ap_id: Optional[str] = Field(default=None, description="指定單台 AP ID（scope=single_ap 時生效）")
    controller_host: Optional[str] = Field(default=None, description="指定控制器 / Virtual Controller / AP IP")
    cli_profile: str = Field(default="instant", description="instant (Instant AP/VC) | controller (AOS Controller)")
    focus: str = Field(default="all", description="all | roaming | signal | disconnect")
    port: int = Field(default=22, ge=1, le=65535)
    username: Optional[str] = None
    password: Optional[str] = None
    operator: str = Field(default="it-admin")





