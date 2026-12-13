"""FastAPI 請求與回應資料模型 (Pydantic v2)。"""

from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field


class SeatUpdateRequest(BaseModel):
    pos_x: Optional[float] = Field(None, ge=0, le=100, description="平面圖相對 X% 座標")
    pos_y: Optional[float] = Field(None, ge=0, le=100, description="平面圖相對 Y% 座標")
    zone: Optional[str] = None
    jack_id: Optional[str] = None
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
    pos_x: float = Field(..., ge=0, le=100)
    pos_y: float = Field(..., ge=0, le=100)
    jack_id: Optional[str] = None
    expected_mac: Optional[str] = None


class VlanChangeRequest(BaseModel):
    vlan: int = Field(..., ge=1, le=4094, description="目標 VLAN ID")
    operator: str = Field(default="it-admin", description="執行人員帳號")
    reason: Optional[str] = Field(default=None, description="異動原因")


class PoeBounceRequest(BaseModel):
    operator: str = Field(default="it-admin", description="執行人員帳號")
    reason: Optional[str] = Field(default="重啟 IP Phone 話機 PoE 供電")


class TriggerScanRequest(BaseModel):
    simulate_event: bool = Field(
        default=True,
        description="在 Mock 模式下，是否隨機模擬一個網路狀態微調事件以利測試介面反應",
    )
    operator: str = Field(default="it-admin")
