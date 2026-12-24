"""無線終端 MAC 連線追蹤、跨 AP 漫遊與斷線自動診斷服務。

讓維運人員只需輸入終端設備的 MAC Address，系統即自動連線至控制器 / Virtual Controller 或
平行查詢各納管 AP，免去手動在控制器逐台選擇 AP 與重複輸入多道 CLI 指令的流程，並自動解析：
- 目前所在 AP、對應 Switch/Port、SSID、頻段/頻道、RSSI/SNR 訊號強度、速率與重試率
- 跨 AP 漫遊切換路徑（偵測乒乓漫遊 Ping-Pong Roaming）
- 802.11 Deauth / Disassoc / Auth-Tracebuf / 無線日誌斷線事件與 Reason Code 中文解析
- 原始 CLI 執行指令、篩選後重點行與完整終端回傳輸出
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import re
import time
from typing import Any

from app.config import settings
from app.database import Database


# IEEE 802.11 常見斷線 / 漫遊 Reason Code 白話對照表
REASON_CODE_MAP: dict[int, tuple[str, str]] = {
    1: ("未指定原因 (Unspecified)", "常見於終端驅動重置或 AP 主動清除異常連線，建議搭配重試率與鄰近干擾檢視"),
    2: ("先前驗證已失效 (Previous Auth Invalid)", "終端未完成重新驗證即送出封包，常見於休眠喚醒或快速漫遊失敗"),
    3: ("終端主動離開網路 (Deauth Leaving)", "使用者裝置主動切斷連線（如休眠、切換 Wi-Fi 或驅動切換 AP）"),
    4: ("閒置逾時斷線 (Inactivity / Ageout)", "AP 長時間未收到終端回應（常見於訊號死角、省電休眠或封包嚴重遺失）"),
    5: ("AP 連線數已滿 (AP Unable to Handle)", "該顆 AP 同時連線終端過載，建議分散負載或確認覆蓋規劃"),
    6: ("未認證封包 (Class 2 Frame from Non-Auth)", "終端在未完成驗證狀態下傳送資料，常見於跨 AP 漫遊交握不同步"),
    7: ("未關聯封包 (Class 3 Frame from Non-Assoc)", "終端已切換至另一顆 AP 但原 AP 仍收到殘留封包，常見於頻繁漫遊"),
    8: ("終端主動離站切換 AP (Disassoc Leaving BSS)", "終端主動觸發漫遊切換至另一顆 AP；若短時間內反覆出現即為乒乓漫遊"),
    14: ("MIC 金鑰校驗失敗 (MIC Failure)", "無線加密金鑰校驗異常，請檢查金鑰與驅動相容性"),
    15: ("4-Way Handshake 金鑰交握逾時", "常見於密碼錯誤、訊號過弱導致 EAPOL 封包遺失，或 802.11r/PMF 相容性問題"),
    16: ("群組金鑰更新逾時 (Group Key Timeout)", "終端省電休眠未及時回應 GTK 更新，建議檢查省電設定與廣播品質"),
    23: ("802.1X 驗證失敗 (IEEE 802.1X Auth Failed)", "請檢查 RADIUS / NPS 憑證、帳號狀態或伺服器回應逾時"),
    34: ("訊號過弱 / 遺失過多 ACK (Low ACK / Disassoc)", "AP 連續未收到終端 ACK 回應而強制踢除，通常代表訊號嚴重衰減或同頻干擾"),
    36: ("終端要求切換通道/離開 (STA Leaving)", "終端自行決定切換基地台或頻段"),
    45: ("QoS 機制或頻寬不足", "無線通道負載過高，建議檢查通道利用率與鄰近干擾"),
}


def normalize_mac(raw: str) -> str:
    """接受 aa:bb:cc:dd:ee:ff / aa-bb-cc-dd-ee-ff / aabb.ccdd.eeff / aabbccddeeff，統一轉成小寫冒號格式。"""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", (raw or "").strip()).lower()
    if len(cleaned) != 12:
        raise ValueError("MAC Address 格式不正確，請輸入 12 碼十六進位位址（例如 aa:bb:cc:11:22:01 或 aabb.cc11.2201）")
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def parse_client_query(raw: str) -> tuple[str, str | None, str | None]:
    """解析使用者輸入：自動辨識為 IPv4 位址或 MAC Address，回傳 (query_type, mac_colon, ip_str)。"""
    text = (raw or "").strip()
    if not text:
        raise ValueError("請輸入欲查詢的終端 MAC Address 或 IPv4 位址")
    try:
        ip_obj = ipaddress.IPv4Address(text)
        return ("ip", None, str(ip_obj))
    except ValueError:
        pass
    try:
        mac_colon = normalize_mac(text)
        return ("mac", mac_colon, None)
    except ValueError as exc:
        raise ValueError(
            "查詢格式不正確：請輸入有效的 MAC Address（例如 aa:bb:cc:11:22:01）或 IPv4 位址（例如 10.0.60.142）"
        ) from exc


def extract_mac_for_ip(ip_str: str, cli_output: str) -> str | None:
    """從 show clients / show user-table / show arp 輸出中，找出與指定 IP 同一行的終端 MAC Address。"""
    if not ip_str or not cli_output:
        return None
    ip_pat = re.compile(rf"(?<!\d){re.escape(ip_str)}(?!\d)")
    mac_pat = re.compile(
        r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b|\b(?:[0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}\b"
    )
    for line in cli_output.splitlines():
        if not ip_pat.search(line):
            continue
        m = mac_pat.search(line)
        if m:
            try:
                return normalize_mac(m.group(0))
            except ValueError:
                continue
    return None


def mac_variants(mac_colon: str) -> list[str]:
    """回傳冒號、連字號、點分與無分隔 4 種 MAC 表現形式，供各廠牌 CLI 輸出比對。"""
    hex12 = mac_colon.replace(":", "").lower()
    dash = "-".join(hex12[i : i + 2] for i in range(0, 12, 2))
    dot = ".".join(hex12[i : i + 4] for i in range(0, 12, 4))
    return [mac_colon.lower(), dash, dot, hex12]


def classify_signal(rssi_dbm: int | None, snr_db: int | None) -> tuple[str, str]:
    """將 RSSI (dBm) / SNR (dB) 轉換為訊號品質等級與中文標籤。"""
    if rssi_dbm is not None:
        if rssi_dbm >= -60:
            return ("excellent", "極佳")
        if rssi_dbm >= -68:
            return ("good", "良好")
        if rssi_dbm >= -74:
            return ("fair", "偏弱（易觸發漫遊）")
        return ("poor", "過弱（易斷線 / 丟包）")
    if snr_db is not None:
        if snr_db >= 35:
            return ("excellent", "極佳")
        if snr_db >= 25:
            return ("good", "良好")
        if snr_db >= 18:
            return ("fair", "偏弱（易觸發漫遊）")
        return ("poor", "過弱（易斷線 / 丟包）")
    return ("unknown", "未知")


def build_diagnostic_commands(
    mac_colon: str | None,
    cli_profile: str = "instant",
    focus: str = "all",
    ip_address: str | None = None,
) -> list[dict[str, str]]:
    """依無線架構模式（Instant AP/VC 或 Controller AOS）自動產生診斷 CLI 指令組，支援 MAC 與 IP 查詢。"""
    prof = (cli_profile or "instant").strip().lower()
    foc = (focus or "all").strip().lower()
    mac_arg = mac_colon or "<CLIENT_MAC>"

    if prof == "controller":
        specs: list[dict[str, str]] = []
        if ip_address:
            specs.append(
                {
                    "cmd": f"show user-table ip {ip_address}",
                    "category": "connection",
                    "purpose": f"透過終端 IP ({ip_address}) 反查目前關聯之 AP、MAC、SSID 與角色",
                }
            )
        specs.extend(
            [
                {
                    "cmd": f"show user-table mac {mac_arg}",
                    "category": "connection",
                    "purpose": "查詢控制器終端清單（目前所屬 AP、IP、SSID、角色與連線時長）",
                },
                {
                    "cmd": f"show ap association client-mac {mac_arg}",
                    "category": "signal",
                    "purpose": "查詢終端目前關聯 AP、頻段、頻道、SNR/RSSI 與連線狀態",
                },
                {
                    "cmd": f"show ap client trail-info {mac_arg}",
                    "category": "roaming",
                    "purpose": "查詢終端跨 AP 漫遊切換歷史軌跡、時間點與切換原因",
                },
                {
                    "cmd": f"show ap debug client-stats {mac_arg}",
                    "category": "signal",
                    "purpose": "查詢封包統計、Rx/Tx 重試率、錯誤封包與訊號品質指標",
                },
                {
                    "cmd": f"show ap debug auth-tracebuf mac {mac_arg}",
                    "category": "disconnect",
                    "purpose": "查詢 802.11 Auth / Assoc / Reassoc / Deauth / Disassoc 與 Reason Code",
                },
                {
                    "cmd": "show log wireless 80",
                    "category": "log",
                    "purpose": "擷取近期無線日誌中與該終端相關的漫遊、斷線與 ClientMatch 紀錄",
                },
            ]
        )
    else:
        # 預設 Instant AP / Virtual Controller CLI（免逐台手動挑 AP、指令一次撈齊）
        specs = [
            {
                "cmd": "show clients",
                "category": "connection",
                "purpose": (
                    f"查詢目前連線終端總表（自動以 IP {ip_address} 反查 MAC、所屬 AP、SSID、訊號與速率）"
                    if ip_address
                    else "查詢目前連線終端總表（所屬 AP、IP、SSID、Signal/SNR、速率與頻道）"
                ),
            },
            {
                "cmd": "show ap debug client-table",
                "category": "signal",
                "purpose": "查詢詳細無線終端表（SNR、RSSI、Tx/Rx、Retries、連線與閒置時間）",
            },
            {
                "cmd": f"show ap debug client-stats {mac_arg}",
                "category": "signal",
                "purpose": "查詢該 MAC 的即時 RSSI、速率分佈、重試次數與封包遺失統計",
            },
            {
                "cmd": f"show ap debug auth-tracebuf mac {mac_arg}",
                "category": "disconnect",
                "purpose": "查詢 802.11 驗證、關聯、漫遊、Deauth/Disassoc 與斷線 Reason Code",
            },
            {
                "cmd": f"show ap client trail-info {mac_arg}",
                "category": "roaming",
                "purpose": "查詢該 MAC 跨 AP 漫遊切換歷史軌跡（若韌體版本支援）",
            },
            {
                "cmd": "show log wireless 80",
                "category": "log",
                "purpose": "擷取近期無線日誌並自動篩選此終端的漫遊 / 斷線 / 訊號異常紀錄",
            },
        ]

    if foc == "signal":
        return [s for s in specs if s["category"] in ("connection", "signal")]
    if foc == "roaming":
        return [s for s in specs if s["category"] in ("connection", "roaming", "disconnect", "log")]
    if foc == "disconnect":
        return [s for s in specs if s["category"] in ("connection", "disconnect", "log")]
    return specs


class WirelessDiagService:
    """無線終端 MAC 一鍵診斷引擎（支援真實 SSH 平行查詢與模擬展示模式）。"""

    def __init__(self, db: Database, discovery_service: Any):
        self.db = db
        self.discovery = discovery_service

    # ------------------------------------------------------------------
    # 結構化 SSH 執行（逐條指令獨立回收輸出，方便前端摺疊與自動解析）
    # ------------------------------------------------------------------
    @classmethod
    def _run_structured_ssh(
        cls,
        *,
        host: str,
        port: int,
        username: str,
        password: str,
        command_specs: list[dict[str, str]],
        timeout: float = 10.0,
    ) -> list[dict[str, Any]]:
        import paramiko

        def _strip_ansi(text: str) -> str:
            return re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]|\r", "", text or "")

        def _recv_until_prompt(chan: Any, max_wait: float = 4.5, idle_after_data: float = 0.6) -> str:
            buf = ""
            deadline = time.monotonic() + max_wait
            last_data = time.monotonic()
            pages = 0
            while time.monotonic() < deadline:
                if chan.recv_ready():
                    chunk = chan.recv(8192).decode("utf-8", errors="ignore")
                    if chunk:
                        buf += chunk
                        last_data = time.monotonic()
                        clean = _strip_ansi(buf)
                        tail = clean.rstrip()
                        if ("--More--" in tail or "-- More --" in tail) and pages < 8:
                            pages += 1
                            chan.send(" ")
                            continue
                        if re.search(r"([#>]\s*|\bPassword:\s*|\bUser:\s*|\bUsername:\s*)$", tail, re.I):
                            time.sleep(0.12)
                            while chan.recv_ready():
                                buf += chan.recv(8192).decode("utf-8", errors="ignore")
                            break
                else:
                    if buf and (time.monotonic() - last_data) >= idle_after_data:
                        break
                    time.sleep(0.08)
            return _strip_ansi(buf)

        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        results: list[dict[str, Any]] = []
        try:
            client.connect(
                hostname=host,
                port=port,
                username=username,
                password=password,
                timeout=timeout,
                auth_timeout=timeout,
                banner_timeout=timeout,
                look_for_keys=False,
                allow_agent=False,
            )
            chan = client.invoke_shell(term="vt100", width=220, height=60)
            chan.settimeout(timeout)

            banner = _recv_until_prompt(chan, max_wait=4.0, idle_after_data=0.7)
            if re.search(r"(User|Username):\s*$", banner.rstrip(), re.I):
                chan.send(f"{username}\n")
                banner = _recv_until_prompt(chan, max_wait=3.0)
            if re.search(r"Password:\s*$", banner.rstrip(), re.I):
                chan.send(f"{password}\n")
                banner = _recv_until_prompt(chan, max_wait=3.0)
            if banner.rstrip().endswith(">"):
                chan.send("enable\n")
                out_en = _recv_until_prompt(chan, max_wait=2.5)
                if re.search(r"Password:\s*$", out_en.rstrip(), re.I):
                    chan.send(f"{password}\n")
                    _recv_until_prompt(chan, max_wait=2.5)

            # 關閉分頁（若裝置支援，失敗亦無妨）
            chan.send("no paging\n")
            _recv_until_prompt(chan, max_wait=1.5, idle_after_data=0.35)

            for spec in command_specs:
                cmd = spec["cmd"].strip()
                chan.send(f"{cmd}\n")
                out = _recv_until_prompt(chan, max_wait=5.0, idle_after_data=0.65)
                low = out.lower()
                err_msg = None
                if "invalid input" in low or "unknown command" in low:
                    err_msg = "此韌體版本不支援該指令（已自動略過）"
                elif "permission denied" in low:
                    err_msg = "帳號權限不足（Permission denied）"
                results.append(
                    {
                        "cmd": cmd,
                        "category": spec["category"],
                        "purpose": spec["purpose"],
                        "output": out.strip(),
                        "has_error": bool(err_msg),
                        "error_msg": err_msg,
                    }
                )

            try:
                chan.send("exit\n")
                time.sleep(0.1)
            except Exception:
                pass
            return results
        finally:
            try:
                client.close()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # CLI 輸出智慧解析器（支援 Aruba Instant / AOS Controller 常見表格與日誌）
    # ------------------------------------------------------------------
    @staticmethod
    def _filter_mac_lines(output: str, variants: list[str]) -> list[str]:
        if not output:
            return []
        matched: list[str] = []
        for line in output.splitlines():
            low = line.lower()
            if any(v in low for v in variants):
                s = line.strip()
                if s and s not in matched:
                    matched.append(s)
        return matched

    @classmethod
    def _parse_association_from_outputs(
        cls,
        mac_colon: str,
        ap_id: str,
        ap_ip: str,
        cmd_results: list[dict[str, Any]],
    ) -> dict[str, Any] | None:
        """從 show clients / client-table / user-table / association / client-stats 解析終端即時連線資訊。"""
        variants = mac_variants(mac_colon)
        assoc: dict[str, Any] = {
            "ap_id": ap_id,
            "ap_ip": ap_ip,
            "ap_name_reported": None,
            "client_ip": None,
            "ssid": None,
            "band": None,
            "channel": None,
            "rssi_dbm": None,
            "snr_db": None,
            "tx_rate_mbps": None,
            "rx_rate_mbps": None,
            "retry_pct": None,
            "vlan": None,
            "uptime": None,
            "flags": None,
        }
        found_live_entry = False

        for item in cmd_results:
            if item.get("has_error"):
                continue
            cmd_low = item["cmd"].lower()
            out = item.get("output") or ""
            lines = out.splitlines()

            # 1. 表格型輸出：show clients / show ap debug client-table / show user-table / show ap association
            if any(k in cmd_low for k in ("show clients", "client-table", "user-table", "ap association")):
                header_cols: list[str] = []
                for line in lines:
                    s = line.strip()
                    low = s.lower()
                    if any(h in low for h in ("mac", "name", "ip", "essid", "ssid", "channel", "signal", "snr")):
                        if not any(v in low for v in variants) and len(re.split(r"\s{2,}", s)) >= 4:
                            header_cols = [c.strip().lower() for c in re.split(r"\s{2,}", s)]
                    if any(v in low for v in variants):
                        # 排除回顯指令本身
                        if low.startswith("show ") or "#" in low.split()[0]:
                            continue
                        found_live_entry = True
                        # 擷取 IP
                        ip_m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", s)
                        if ip_m and not assoc["client_ip"] and ip_m.group(1) != ap_ip:
                            assoc["client_ip"] = ip_m.group(1)

                        # 擷取負值 RSSI (-30 ~ -99)
                        rssi_m = re.search(r"(-\d{2})\s*(?:dbm)?\b", s, re.I)
                        if rssi_m:
                            val = int(rssi_m.group(1))
                            if -100 <= val <= -20:
                                assoc["rssi_dbm"] = val

                        # 擷取明確標註的 SNR / Signal / Speed / Channel / Band
                        snr_m = re.search(r"\bsnr[:=\s]+(\d{1,2})\b", s, re.I)
                        if snr_m:
                            assoc["snr_db"] = int(snr_m.group(1))

                        ch_m = re.search(r"\b(?:ch(?:annel)?[:=\s]+)?(\d{1,3}[+-]?|[1-9]\d?[eE]?)\s*(?:\((?:2\.4|5|6)\s*ghz\))", s, re.I)
                        if ch_m and not assoc["channel"]:
                            assoc["channel"] = ch_m.group(1)

                        band_m = re.search(r"\b(6\s*ghz|5\s*ghz|2\.4\s*ghz|802\.11(?:ax|ac|n|a|g|be))\b", s, re.I)
                        if band_m and not assoc["band"]:
                            assoc["band"] = band_m.group(1).upper().replace(" ", "")

                        # 依欄位對齊（多空白切割）精準讀取 Name / ESSID / AP / Channel / Signal / Speed
                        cols = re.split(r"\s{2,}", s)
                        if header_cols and len(cols) >= 4:
                            for idx_c, h_name in enumerate(header_cols):
                                if idx_c >= len(cols):
                                    break
                                val_c = cols[idx_c].strip()
                                if not val_c or val_c == "-":
                                    continue
                                if ("essid" in h_name or "ssid" in h_name or "network" in h_name) and not assoc["ssid"]:
                                    assoc["ssid"] = val_c
                                elif ("access point" in h_name or h_name in ("ap", "ap name", "ap-name")) and not assoc["ap_name_reported"]:
                                    assoc["ap_name_reported"] = val_c
                                elif "channel" in h_name and not assoc["channel"]:
                                    assoc["channel"] = val_c
                                    ch_num_m = re.match(r"(\d+)", val_c)
                                    if ch_num_m and not assoc["band"]:
                                        cn = int(ch_num_m.group(1))
                                        assoc["band"] = "2.4GHz" if cn <= 14 else ("5GHz" if cn <= 177 else "6GHz")
                                elif ("signal" in h_name or "snr" in h_name) and re.match(r"^-?\d+", val_c):
                                    n_val = int(re.match(r"(-?\d+)", val_c).group(1))
                                    if n_val < 0:
                                        assoc["rssi_dbm"] = n_val
                                    elif 0 <= n_val <= 90:
                                        assoc["snr_db"] = n_val
                                elif "speed" in h_name or "rate" in h_name:
                                    sp_m = re.search(r"(\d+(?:\.\d+)?)", val_c)
                                    if sp_m and assoc["tx_rate_mbps"] is None:
                                        assoc["tx_rate_mbps"] = float(sp_m.group(1))
                                elif "vlan" in h_name and val_c.isdigit():
                                    assoc["vlan"] = int(val_c)
                                elif ("uptime" in h_name or "age" in h_name or "assoc" in h_name) and not assoc["uptime"]:
                                    assoc["uptime"] = val_c

            # 2. Key-Value 統計輸出：show ap debug client-stats <mac>
            if "client-stats" in cmd_low:
                if "no client" not in out.lower() and "not found" not in out.lower() and len(out) > 40:
                    # 確認有實際統計數值
                    if re.search(r"(?:RSSI|SNR|Packets|Retries|Data Rate|Tx|Rx)", out, re.I):
                        found_live_entry = True
                    m_rssi = re.search(r"(?:Last\s+Rx\s+RSSI|Signal|RSSI)[^-\d]{1,20}(-\d{2})\b", out, re.I)
                    if m_rssi:
                        assoc["rssi_dbm"] = int(m_rssi.group(1))
                    m_snr = re.search(r"(?:Last\s+Rx\s+SNR|Current\s+SNR|SNR)[^\d]{1,20}(\d{1,2})\b", out, re.I)
                    if m_snr:
                        assoc["snr_db"] = int(m_snr.group(1))
                    m_tx = re.search(r"(?:Last\s+Tx\s+Rate|Tx\s+Data\s+Rate|Tx\s+Rate)[^\d]{1,20}(\d+(?:\.\d+)?)", out, re.I)
                    if m_tx:
                        assoc["tx_rate_mbps"] = float(m_tx.group(1))
                    m_rx = re.search(r"(?:Last\s+Rx\s+Rate|Rx\s+Data\s+Rate|Rx\s+Rate)[^\d]{1,20}(\d+(?:\.\d+)?)", out, re.I)
                    if m_rx:
                        assoc["rx_rate_mbps"] = float(m_rx.group(1))
                    m_retry_pct = re.search(r"(?:Retry\s+Rate|Retries\s*%|Tx\s+Retry\s*%)[^\d]{1,20}(\d+(?:\.\d+)?)\s*%", out, re.I)
                    if m_retry_pct:
                        assoc["retry_pct"] = float(m_retry_pct.group(1))
                    else:
                        # 嘗試從 Tx Frames 與 Tx Retries 計算重試百分比
                        m_frames = re.search(r"(?:Tx\s+Data\s+Frames|Tx\s+Frames|Tx\s+Packets)[^\d]{1,20}(\d+)", out, re.I)
                        m_ret = re.search(r"(?:Tx\s+Data\s+Retries|Tx\s+Retries|Retry\s+Frames)[^\d]{1,20}(\d+)", out, re.I)
                        if m_frames and m_ret:
                            tf = int(m_frames.group(1))
                            tr = int(m_ret.group(1))
                            if tf > 0:
                                assoc["retry_pct"] = round(min(100.0, (tr / tf) * 100.0), 1)
                    m_ssid = re.search(r"(?:ESSID|SSID)\s*[:=]\s*([^\s,\n]+)", out, re.I)
                    if m_ssid and not assoc["ssid"]:
                        assoc["ssid"] = m_ssid.group(1).strip()
                    m_ch = re.search(r"(?:Channel|Chan)\s*[:=]\s*([0-9a-zA-Z+-]+)", out, re.I)
                    if m_ch and not assoc["channel"]:
                        assoc["channel"] = m_ch.group(1).strip()

        if not found_live_entry:
            return None

        # 若只抓到 SNR 未抓到 RSSI，依典型底噪 -95 dBm 推估 RSSI（反之亦然）
        if assoc["rssi_dbm"] is None and assoc["snr_db"] is not None:
            assoc["rssi_dbm"] = max(-95, min(-25, assoc["snr_db"] - 95))
        elif assoc["snr_db"] is None and assoc["rssi_dbm"] is not None:
            assoc["snr_db"] = max(0, assoc["rssi_dbm"] + 95)

        if assoc["channel"] and not assoc["band"]:
            ch_num_m = re.match(r"(\d+)", str(assoc["channel"]))
            if ch_num_m:
                cn = int(ch_num_m.group(1))
                assoc["band"] = "2.4GHz" if cn <= 14 else ("5GHz" if cn <= 177 else "6GHz")

        q_code, q_label = classify_signal(assoc["rssi_dbm"], assoc["snr_db"])
        assoc["signal_quality"] = q_code
        assoc["signal_label"] = q_label
        return assoc

    @classmethod
    def _parse_events_from_outputs(
        cls,
        mac_colon: str,
        ap_id: str,
        ap_ip: str,
        cmd_results: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """從 trail-info、auth-tracebuf、show log wireless 解析跨 AP 漫遊與斷線時間軸事件。"""
        variants = mac_variants(mac_colon)
        events: list[dict[str, Any]] = []
        seen_keys: set[str] = set()

        for item in cmd_results:
            if item.get("has_error"):
                continue
            cmd_low = item["cmd"].lower()
            out = item.get("output") or ""
            source_tag = (
                "trail-info"
                if "trail-info" in cmd_low
                else ("auth-tracebuf" if "auth-tracebuf" in cmd_low else ("wireless-log" if "show log" in cmd_low else "cli"))
            )
            if source_tag == "cli":
                continue

            for raw_line in out.splitlines():
                line = raw_line.strip()
                if not line or line.lower().startswith("show ") or re.match(r"^[-=]+$", line):
                    continue
                low = line.lower()

                # wireless log 需包含該 MAC；trail-info 與 auth-tracebuf 本身已依 MAC 過濾但仍排除表頭
                if source_tag == "wireless-log" and not any(v in low for v in variants):
                    continue
                if source_tag in ("trail-info", "auth-tracebuf"):
                    if any(skip in low for skip in ("auth trace buffer", "timestamp", "ap client trail", "total:", "no client", "not found")):
                        continue
                    # 跳過純提示符號行
                    if re.match(r"^[A-Za-z0-9._-]+[#>]\s*$", line):
                        continue

                # 擷取時間戳記
                ts_m = re.search(
                    r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{2}:\d{2}:\d{2})",
                    line,
                )
                ts_str = ts_m.group(1) if ts_m else "—"

                # 擷取 Reason Code
                reason_code: int | None = None
                rc_m = re.search(r"(?:reason(?:\s*code)?|rc)\s*[:=\s#]*(\d{1,3})\b", line, re.I)
                if rc_m:
                    reason_code = int(rc_m.group(1))
                reason_title, reason_hint = REASON_CODE_MAP.get(reason_code, (None, None)) if reason_code is not None else (None, None)

                # 擷取訊號強度
                rssi_val: int | None = None
                snr_val: int | None = None
                m_rssi = re.search(r"(?:rssi|signal)?\s*[:=]?\s*(-\d{2})\s*(?:dbm)?\b", line, re.I)
                if m_rssi:
                    rv = int(m_rssi.group(1))
                    if -100 <= rv <= -20:
                        rssi_val = rv
                m_snr = re.search(r"\bsnr\s*[:=]?\s*(\d{1,2})\b", line, re.I)
                if m_snr:
                    snr_val = int(m_snr.group(1))

                # 偵測事件中明確提及的 AP 名稱（常見於 Controller 的 trail-info）
                ev_ap = ap_id
                ap_m = re.search(r"\b(AP[-_][A-Za-z0-9_-]+|[A-Za-z0-9]+-AP[-_]?[0-9]+)\b", line)
                if ap_m:
                    ev_ap = ap_m.group(1)

                # 事件分類
                ev_type = "info"
                ev_label = "無線事件"
                severity = "info"
                if any(k in low for k in ("deauth", "disassoc", "station-down", "ageout", "kick", "disconnect", "low-ack", "low ack")):
                    ev_type = "disconnect"
                    ev_label = "斷線 / 離站 (Deauth/Disassoc)"
                    severity = "critical" if (reason_code in (4, 15, 23, 34) or "ageout" in low or "fail" in low) else "warning"
                elif any(k in low for k in ("reassoc", "roam", "clientmatch", "steer", "handoff", "transition", "move")):
                    ev_type = "roam"
                    ev_label = "跨 AP 漫遊切換 (Roam/Steer)"
                    severity = "warning"
                elif any(k in low for k in ("fail", "timeout", "denied", "reject", "error")):
                    ev_type = "auth_fail"
                    ev_label = "驗證 / 交握異常"
                    severity = "critical"
                elif any(k in low for k in ("assoc-req", "assoc-resp", "station-up", "assoc", "connected", "auth-ok", "wpa2-key", "eap-success")):
                    ev_type = "assoc"
                    ev_label = "成功關聯 / 上線"
                    severity = "ok"
                elif source_tag == "trail-info":
                    ev_type = "roam"
                    ev_label = "漫遊軌跡紀錄"
                    severity = "info"
                else:
                    # 過濾掉與連線/漫遊/斷線無關的雜訊行
                    continue

                dedup_key = f"{ts_str}|{ev_ap}|{ev_type}|{reason_code}|{line[:60]}"
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                events.append(
                    {
                        "timestamp": ts_str,
                        "ap_id": ev_ap,
                        "ap_ip": ap_ip,
                        "source": source_tag,
                        "event_type": ev_type,
                        "event_label": ev_label,
                        "severity": severity,
                        "reason_code": reason_code,
                        "reason_text": reason_title,
                        "reason_hint": reason_hint,
                        "rssi_dbm": rssi_val,
                        "snr_db": snr_val,
                        "detail": line[:220],
                    }
                )

        # 依時間字串由舊到新排序（保留原順序作為次序）
        events.sort(key=lambda e: e["timestamp"] if e["timestamp"] != "—" else "9999")
        return events

    # ------------------------------------------------------------------
    # 自動問題診斷（乒乓漫遊 / 弱訊號 / 高重試 / 斷線根因）
    # ------------------------------------------------------------------
    @staticmethod
    def _build_roaming_path_and_diagnosis(
        mac_colon: str,
        association: dict[str, Any] | None,
        timeline: list[dict[str, Any]],
        ap_meta_map: dict[str, dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
        roaming_path: list[dict[str, Any]] = []
        last_ap = None
        for ev in timeline:
            if ev["event_type"] in ("roam", "assoc", "disconnect"):
                cur_ap = ev["ap_id"]
                if not roaming_path or cur_ap != last_ap or ev["event_type"] == "disconnect":
                    meta = ap_meta_map.get(cur_ap, {})
                    roaming_path.append(
                        {
                            "timestamp": ev["timestamp"],
                            "ap_id": cur_ap,
                            "floor": meta.get("floor") or "",
                            "switch_id": meta.get("parent_device_id") or "",
                            "switch_port": meta.get("parent_port") or "",
                            "event_type": ev["event_type"],
                            "event_label": ev["event_label"],
                            "rssi_dbm": ev.get("rssi_dbm"),
                            "snr_db": ev.get("snr_db"),
                            "reason_code": ev.get("reason_code"),
                            "reason_text": ev.get("reason_text"),
                        }
                    )
                    last_ap = cur_ap

        # 若目前有在線 AP 但尚未出現在路徑末端，補上當前節點
        if association and (not roaming_path or roaming_path[-1]["ap_id"] != association["ap_id"]):
            cur_ap = association["ap_id"]
            meta = ap_meta_map.get(cur_ap, {})
            roaming_path.append(
                {
                    "timestamp": "目前在線",
                    "ap_id": cur_ap,
                    "floor": meta.get("floor") or "",
                    "switch_id": meta.get("parent_device_id") or "",
                    "switch_port": meta.get("parent_port") or "",
                    "event_type": "current",
                    "event_label": "目前連線 AP",
                    "rssi_dbm": association.get("rssi_dbm"),
                    "snr_db": association.get("snr_db"),
                    "reason_code": None,
                    "reason_text": None,
                }
            )

        # 計算跨 AP 切換次數與是否發生乒乓漫遊（A -> B -> A）
        ap_hops: list[str] = []
        for step in roaming_path:
            if not ap_hops or ap_hops[-1] != step["ap_id"]:
                ap_hops.append(step["ap_id"])

        ap_switch_count = max(0, len(ap_hops) - 1)
        unique_aps = list(dict.fromkeys(ap_hops))
        is_ping_pong = ap_switch_count >= 2 and len(unique_aps) >= 2 and len(ap_hops) > len(unique_aps)

        disconnect_events = [e for e in timeline if e["event_type"] in ("disconnect", "auth_fail")]
        disconnect_count = len(disconnect_events)

        diagnostics: list[dict[str, Any]] = []

        if is_ping_pong:
            diagnostics.append(
                {
                    "severity": "critical",
                    "code": "PING_PONG_ROAMING",
                    "title": f"偵測到乒乓漫遊（Ping-Pong Roaming）：在 {', '.join(unique_aps)} 之間切換 {ap_switch_count} 次",
                    "detail": f"終端 {mac_colon} 切換路徑：{' → '.join(ap_hops)}。當兩顆 AP 覆蓋重疊區訊號相近或 2.4G 功率過大時，容易導致無線網路反覆跳動、視訊/語音瞬斷。",
                    "recommendation": "建議檢查涉及 AP 的發射功率（適度調降 2.4G Tx Power，維持 5G 比 2.4G 高 6 dB）、確認 ClientMatch / 802.11k/v/r 設定，並檢視最低基本速率（min-tx-rate）以避免邊緣黏滯。",
                }
            )
        elif ap_switch_count >= 2:
            diagnostics.append(
                {
                    "severity": "warning",
                    "code": "FREQUENT_ROAMING",
                    "title": f"偵測到多次跨 AP 切換（共 {ap_switch_count} 次，涵蓋 {len(unique_aps)} 顆 AP）",
                    "detail": f"切換路徑：{' → '.join(ap_hops)}。若使用者並未移動座位，代表該位置可能位於多顆 AP 訊號邊界。",
                    "recommendation": "建議比對切換前後的 RSSI/SNR 數值，確認鄰近 AP 的頻道規劃與功率分配是否重疊過高。",
                }
            )

        if association:
            rssi = association.get("rssi_dbm")
            snr = association.get("snr_db")
            retry = association.get("retry_pct")
            if (rssi is not None and rssi <= -74) or (snr is not None and snr <= 18):
                diagnostics.append(
                    {
                        "severity": "critical",
                        "code": "WEAK_SIGNAL",
                        "title": f"無線訊號過弱（RSSI {rssi if rssi is not None else '—'} dBm / SNR {snr if snr is not None else '—'} dB）",
                        "detail": f"目前連在 {association['ap_id']}（{association.get('band') or '未知頻段'} / 頻道 {association.get('channel') or '—'}），訊號已低於建議門檻（-68 dBm / SNR 25 dB），極易造成斷線或速度驟降。",
                        "recommendation": "請確認該座位與 AP 間是否有牆面/金屬機櫃遮擋，或終端是否黏滯在較遠 AP 未漫遊（Sticky Client）；可確認 802.11v / ClientMatch 導引是否啟用。",
                    }
                )
            elif (rssi is not None and rssi <= -69) or (snr is not None and snr <= 24):
                diagnostics.append(
                    {
                        "severity": "warning",
                        "code": "FAIR_SIGNAL",
                        "title": f"無線訊號偏弱（RSSI {rssi if rssi is not None else '—'} dBm / SNR {snr if snr is not None else '—'} dB）",
                        "detail": f"目前連在 {association['ap_id']}，處於漫遊觸發邊緣區間。",
                        "recommendation": "若使用者回報不穩，建議觀察是否持續在鄰近 AP 之間切換。",
                    }
                )

            if retry is not None and retry >= 20.0:
                diagnostics.append(
                    {
                        "severity": "critical" if retry >= 30.0 else "warning",
                        "code": "HIGH_RETRY",
                        "title": f"無線封包重試率偏高（{retry}%）",
                        "detail": "過高的 802.11 Retries 通常代表同頻干擾（Co-Channel Interference）、通道擁擠或終端訊號不佳。",
                        "recommendation": "建議於控制器/AP 檢查通道利用率（ARM Channel Utilization），優先讓終端使用 5GHz 頻段並避開干擾頻道。",
                    }
                )

        if disconnect_count > 0:
            codes = sorted({e["reason_code"] for e in disconnect_events if e.get("reason_code") is not None})
            code_desc = "；".join(
                f"Reason {c} ({REASON_CODE_MAP[c][0]})" if c in REASON_CODE_MAP else f"Reason {c}"
                for c in codes[:4]
            )
            first_hint = next((e["reason_hint"] for e in disconnect_events if e.get("reason_hint")), None)
            diagnostics.append(
                {
                    "severity": "critical" if disconnect_count >= 2 else "warning",
                    "code": "DISCONNECT_EVENTS",
                    "title": f"近期偵測到 {disconnect_count} 筆斷線 / 驗證異常事件",
                    "detail": f"主要斷線代碼：{code_desc}" if code_desc else "無線日誌或 auth-tracebuf 記錄到斷線事件，請查看下方時間軸明細。",
                    "recommendation": first_hint or "建議檢視下方 802.11 Auth-Tracebuf 與無線日誌明細，確認是訊號過弱、金鑰交握逾時或終端主動漫遊所致。",
                }
            )

        if not diagnostics:
            if association:
                diagnostics.append(
                    {
                        "severity": "ok",
                        "code": "HEALTHY",
                        "title": f"無線連線狀態穩定（目前連於 {association['ap_id']}）",
                        "detail": (
                            f"訊號品質良好（RSSI {association.get('rssi_dbm') if association.get('rssi_dbm') is not None else '—'} dBm"
                            f" / SNR {association.get('snr_db') if association.get('snr_db') is not None else '—'} dB），無異常乒乓漫遊或頻繁斷線紀錄。"
                        ),
                        "recommendation": "目前無需調整；若僅特定時段異常，可於問題發生當下再次點擊查詢以抓取即時 auth-tracebuf。",
                    }
                )
            else:
                diagnostics.append(
                    {
                        "severity": "warning",
                        "code": "NOT_ASSOCIATED",
                        "title": "目前未在受查詢 AP 上發現此 MAC 的即時在線連線",
                        "detail": "此終端可能已離線、改走有線網路、使用了隨機 MAC（Private Wi-Fi Address），或連在未納入本次查詢範圍的 AP。",
                        "recommendation": "建議確認手機/筆電是否開啟「隨機硬體位址 / Private Wi-Fi Address」，或改選「全部納管 AP」與確認 AP 管理 IP 及 SSH 帳密。",
                    }
                )

        summary = {
            "associated": bool(association),
            "current_ap": association["ap_id"] if association else None,
            "ap_switch_count": ap_switch_count,
            "unique_aps_touched": len(unique_aps),
            "is_ping_pong": is_ping_pong,
            "disconnect_count": disconnect_count,
            "event_count": len(timeline),
        }
        return roaming_path, diagnostics, summary

    # ------------------------------------------------------------------
    # 關聯本地資料庫（員工座位 / Client 資產 / 交換器埠位）
    # ------------------------------------------------------------------
    def _lookup_local_asset(self, mac_colon: str) -> dict[str, Any] | None:
        seat = self.db.fetch_one(
            """
            SELECT s.seat_id, s.floor, s.zone, e.name AS emp_name, e.dept, e.ext_number,
                   ab.ip_address, ab.dhcp_hostname, ab.switch_id, ab.switch_port
            FROM seats s
            LEFT JOIN employees e ON e.seat_id = s.seat_id
            LEFT JOIN patch_panels pp ON pp.jack_id = s.jack_id
            LEFT JOIN active_bindings ab ON ab.switch_id = pp.switch_id AND ab.switch_port = pp.switch_port
            WHERE LOWER(COALESCE(s.expected_mac, '')) = ? OR LOWER(COALESCE(ab.mac_address, '')) = ?
            LIMIT 1
            """,
            (mac_colon, mac_colon),
        )
        client = self.db.fetch_one(
            """
            SELECT asset_id, hostname, emp_name, dept, floor, seat_id, ip_address, model, os_name
            FROM client_assets
            WHERE LOWER(COALESCE(mac_address, '')) = ?
            LIMIT 1
            """,
            (mac_colon,),
        )
        if not seat and not client:
            return None
        return {
            "emp_name": (seat or {}).get("emp_name") or (client or {}).get("emp_name"),
            "dept": (seat or {}).get("dept") or (client or {}).get("dept"),
            "seat_id": (seat or {}).get("seat_id") or (client or {}).get("seat_id"),
            "floor": (seat or {}).get("floor") or (client or {}).get("floor"),
            "hostname": (client or {}).get("hostname") or (seat or {}).get("dhcp_hostname"),
            "model": (client or {}).get("model"),
            "ip_address": (client or {}).get("ip_address") or (seat or {}).get("ip_address"),
        }

    # ------------------------------------------------------------------
    # 模擬展示資料產生器（供本地 Mock 與 Demo 體驗完整流程）
    # ------------------------------------------------------------------
    def _build_mock_trace(
        self,
        mac_colon: str,
        cli_profile: str,
        focus: str,
        scope: str,
        aps: list[dict[str, Any]],
        ap_meta_map: dict[str, dict[str, Any]],
        cmd_specs: list[dict[str, str]],
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc)

        def _t(mins_ago: int) -> str:
            return (now - timedelta(minutes=mins_ago)).strftime("%H:%M:%S")

        ap1 = aps[0] if len(aps) >= 1 else {"switch_id": "AP-A-01", "mgmt_ip": "10.0.60.11", "floor": "Area-A", "parent_device_id": "SW-ACC-A1", "parent_port": "1/1/45", "vlan": 60}
        ap2 = aps[1] if len(aps) >= 2 else {"switch_id": "AP-A-02", "mgmt_ip": "10.0.60.12", "floor": "Area-A", "parent_device_id": "SW-ACC-A1", "parent_port": "1/1/46", "vlan": 60}
        ap3 = aps[2] if len(aps) >= 3 else ap1

        # 依範例 MAC 或雜湊決定展示情境：0=乒乓漫遊, 1=弱訊號斷線, 2=正常穩定
        if mac_colon == "aa:bb:cc:11:22:01":
            scenario = 0
        elif mac_colon == "aa:bb:cc:11:22:02":
            scenario = 1
        elif mac_colon == "aa:bb:cc:11:22:03":
            scenario = 2
        else:
            scenario = int(hashlib.md5(mac_colon.encode()).hexdigest(), 16) % 3

        ap1_id, ap1_ip = ap1["switch_id"], ap1["mgmt_ip"]
        ap2_id, ap2_ip = ap2["switch_id"], ap2["mgmt_ip"]
        ap3_id, ap3_ip = ap3["switch_id"], ap3["mgmt_ip"]

        if scenario == 0:
            # 情境一：跨 AP 乒乓漫遊（AP1 <-> AP2 反覆切換 + Reason 8 & Reason 34）
            client_ip = "10.0.60.142"
            ap1_outputs = [
                {
                    "cmd": cmd_specs[0]["cmd"],
                    "category": cmd_specs[0]["category"],
                    "purpose": cmd_specs[0]["purpose"],
                    "output": (
                        f"Name       IP Address      MAC Address        OS       ESSID      Access Point  Channel  Type  Role      Signal  Speed (mbps)\n"
                        f"NB-DEMO01  {client_ip:<15} {mac_colon}  Win11    Corp-WiFi  {ap1_id:<12}  149+     AC    employee  -69     433"
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
                {
                    "cmd": "show ap debug client-table",
                    "category": "signal",
                    "purpose": "查詢詳細無線終端表",
                    "output": (
                        f"MAC                ESSID      Channel  Signal  SNR  Speed  Uptime\n"
                        f"{mac_colon}  Corp-WiFi  149+     -69     26   433    00:04:12"
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
                {
                    "cmd": f"show ap debug client-stats {mac_colon}",
                    "category": "signal",
                    "purpose": "查詢該 MAC 的即時 RSSI、速率與重試率",
                    "output": (
                        f"Client Stats for {mac_colon} on {ap1_id}\n"
                        f"  ESSID               : Corp-WiFi\n"
                        f"  Channel             : 149+ (5GHz)\n"
                        f"  Last Rx RSSI        : -69 dBm\n"
                        f"  Last Rx SNR         : 26 dB\n"
                        f"  Last Tx Rate        : 433 Mbps\n"
                        f"  Last Rx Rate        : 390 Mbps\n"
                        f"  Tx Data Frames      : 14820\n"
                        f"  Tx Data Retries     : 3408\n"
                        f"  Tx Retry %          : 23.0%"
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
                {
                    "cmd": f"show ap debug auth-tracebuf mac {mac_colon}",
                    "category": "disconnect",
                    "purpose": "查詢 802.11 驗證、漫遊與斷線 Reason Code",
                    "output": "\n".join(
                        [
                            f"{_t(18)}  station-up      {mac_colon}  {ap1_id}  assoc-resp success rssi=-66 snr=29",
                            f"{_t(14)}  disassoc        {mac_colon}  {ap1_id}  STA leaving BSS roam reason=8 rssi=-74",
                            f"{_t(6)}   reassoc-req     {mac_colon}  {ap1_id}  roam back from {ap2_id} rssi=-68 snr=27",
                            f"{_t(4)}   station-up      {mac_colon}  {ap1_id}  wpa2-key complete rssi=-69 snr=26",
                        ]
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
                {
                    "cmd": f"show ap client trail-info {mac_colon}",
                    "category": "roaming",
                    "purpose": "查詢終端跨 AP 漫遊切換歷史軌跡",
                    "output": "\n".join(
                        [
                            f"{_t(18)}  {ap1_id}  Assoc    5GHz Ch149  rssi=-66 snr=29",
                            f"{_t(13)}  {ap2_id}  Roam     5GHz Ch36   rssi=-72 snr=23  ClientMatch/STA-Roam",
                            f"{_t(9)}   {ap1_id}  Roam     5GHz Ch149  rssi=-71 snr=24  STA-Roam",
                            f"{_t(7)}   {ap2_id}  Roam     2.4GHz Ch6  rssi=-75 snr=20  reason=34 low-ack",
                            f"{_t(4)}   {ap1_id}  Roam     5GHz Ch149  rssi=-69 snr=26  Reassoc",
                        ]
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
                {
                    "cmd": "show log wireless 80",
                    "category": "log",
                    "purpose": "擷取近期無線日誌",
                    "output": "\n".join(
                        [
                            f"{_t(14)} stm[1240]: <501080> Deauth/Disassoc {mac_colon} on {ap1_id} reason=8 (STA leaving BSS)",
                            f"{_t(7)}  stm[1240]: <501105> Deauth from {ap2_id} client {mac_colon} reason=34 (low ack / weak signal rssi=-75)",
                            f"{_t(4)}  stm[1240]: <501095> Assoc success {mac_colon} on {ap1_id} SSID Corp-WiFi rssi=-69",
                        ]
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
            ]
            ap2_outputs = [
                {
                    "cmd": cmd_specs[0]["cmd"],
                    "category": cmd_specs[0]["category"],
                    "purpose": cmd_specs[0]["purpose"],
                    "output": f"[此 AP 目前無 {mac_colon} 即時在線紀錄，已改由漫遊日誌撈出歷史切換資訊]",
                    "has_error": False,
                    "error_msg": None,
                },
                {
                    "cmd": f"show ap debug auth-tracebuf mac {mac_colon}",
                    "category": "disconnect",
                    "purpose": "查詢 802.11 驗證、漫遊與斷線 Reason Code",
                    "output": "\n".join(
                        [
                            f"{_t(13)}  reassoc-req     {mac_colon}  {ap2_id}  roam from {ap1_id} rssi=-72 snr=23",
                            f"{_t(7)}   deauth          {mac_colon}  {ap2_id}  disassoc low-ack reason=34 rssi=-75 snr=20",
                        ]
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
            ]
            per_ap_raw = [
                {"ap_id": ap1_id, "ap_ip": ap1_ip, "status": "ok", "matched_client": True, "commands": ap1_outputs},
                {"ap_id": ap2_id, "ap_ip": ap2_ip, "status": "ok", "matched_client": False, "commands": ap2_outputs},
            ]
        elif scenario == 1:
            # 情境二：弱訊號黏滯 + 閒置逾時斷線（RSSI -78 dBm / SNR 17 dB / Retry 32.5% / Reason 4 & 15）
            client_ip = "10.0.60.158"
            ap2_outputs = [
                {
                    "cmd": cmd_specs[0]["cmd"],
                    "category": cmd_specs[0]["category"],
                    "purpose": cmd_specs[0]["purpose"],
                    "output": (
                        f"Name       IP Address      MAC Address        OS       ESSID      Access Point  Channel  Type  Role      Signal  Speed (mbps)\n"
                        f"NB-DEMO02  {client_ip:<15} {mac_colon}  macOS    Corp-WiFi  {ap2_id:<12}  6        N     employee  -78     72"
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
                {
                    "cmd": f"show ap debug client-stats {mac_colon}",
                    "category": "signal",
                    "purpose": "查詢該 MAC 的即時 RSSI、速率與重試率",
                    "output": (
                        f"Client Stats for {mac_colon} on {ap2_id}\n"
                        f"  ESSID               : Corp-WiFi\n"
                        f"  Channel             : 6 (2.4GHz)\n"
                        f"  Last Rx RSSI        : -78 dBm\n"
                        f"  Last Rx SNR         : 17 dB\n"
                        f"  Last Tx Rate        : 72 Mbps\n"
                        f"  Last Rx Rate        : 54 Mbps\n"
                        f"  Tx Retry %          : 32.5%"
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
                {
                    "cmd": f"show ap debug auth-tracebuf mac {mac_colon}",
                    "category": "disconnect",
                    "purpose": "查詢 802.11 驗證、漫遊與斷線 Reason Code",
                    "output": "\n".join(
                        [
                            f"{_t(25)}  deauth          {mac_colon}  {ap2_id}  inactivity ageout reason=4 rssi=-81 snr=14",
                            f"{_t(24)}  wpa2-key        {mac_colon}  {ap2_id}  4-way handshake timeout reason=15 rssi=-79",
                            f"{_t(22)}  station-up      {mac_colon}  {ap2_id}  assoc-resp success rssi=-78 snr=17",
                        ]
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
                {
                    "cmd": "show log wireless 80",
                    "category": "log",
                    "purpose": "擷取近期無線日誌",
                    "output": f"{_t(25)} stm[1240]: <501080> Deauth {mac_colon} on {ap2_id} reason=4 (inactivity ageout) rssi=-81",
                    "has_error": False,
                    "error_msg": None,
                },
            ]
            per_ap_raw = [
                {"ap_id": ap2_id, "ap_ip": ap2_ip, "status": "ok", "matched_client": True, "commands": ap2_outputs},
                {
                    "ap_id": ap1_id,
                    "ap_ip": ap1_ip,
                    "status": "ok",
                    "matched_client": False,
                    "commands": [
                        {
                            "cmd": cmd_specs[0]["cmd"],
                            "category": cmd_specs[0]["category"],
                            "purpose": cmd_specs[0]["purpose"],
                            "output": f"[此 AP 無 {mac_colon} 紀錄]",
                            "has_error": False,
                            "error_msg": None,
                        }
                    ],
                },
            ]
        else:
            # 情境三：訊號良好且穩定連線（5GHz / RSSI -54 dBm / SNR 41 dB / Retry 3.2%）
            client_ip = "10.0.60.175"
            ap3_outputs = [
                {
                    "cmd": cmd_specs[0]["cmd"],
                    "category": cmd_specs[0]["category"],
                    "purpose": cmd_specs[0]["purpose"],
                    "output": (
                        f"Name       IP Address      MAC Address        OS       ESSID      Access Point  Channel  Type  Role      Signal  Speed (mbps)\n"
                        f"NB-DEMO03  {client_ip:<15} {mac_colon}  Win11    Corp-WiFi  {ap3_id:<12}  100E     AX    employee  -54     866"
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
                {
                    "cmd": f"show ap debug client-stats {mac_colon}",
                    "category": "signal",
                    "purpose": "查詢該 MAC 的即時 RSSI、速率與重試率",
                    "output": (
                        f"Client Stats for {mac_colon} on {ap3_id}\n"
                        f"  ESSID               : Corp-WiFi\n"
                        f"  Channel             : 100E (5GHz)\n"
                        f"  Last Rx RSSI        : -54 dBm\n"
                        f"  Last Rx SNR         : 41 dB\n"
                        f"  Last Tx Rate        : 866 Mbps\n"
                        f"  Last Rx Rate        : 780 Mbps\n"
                        f"  Tx Retry %          : 3.2%"
                    ),
                    "has_error": False,
                    "error_msg": None,
                },
                {
                    "cmd": f"show ap debug auth-tracebuf mac {mac_colon}",
                    "category": "disconnect",
                    "purpose": "查詢 802.11 驗證、漫遊與斷線 Reason Code",
                    "output": f"{_t(45)}  station-up      {mac_colon}  {ap3_id}  assoc-resp success rssi=-54 snr=41",
                    "has_error": False,
                    "error_msg": None,
                },
            ]
            per_ap_raw = [
                {"ap_id": ap3_id, "ap_ip": ap3_ip, "status": "ok", "matched_client": True, "commands": ap3_outputs},
            ]

        # 走與正式環境完全相同的解析、路徑分析與診斷邏輯（確保 Mock 與正式版邏輯一致）
        variants = mac_variants(mac_colon)
        association: dict[str, Any] | None = None
        timeline: list[dict[str, Any]] = []
        for entry in per_ap_raw:
            for c in entry["commands"]:
                c["matched_lines"] = self._filter_mac_lines(c["output"], variants)
            parsed_assoc = self._parse_association_from_outputs(mac_colon, entry["ap_id"], entry["ap_ip"], entry["commands"])
            if parsed_assoc and not association:
                meta = ap_meta_map.get(parsed_assoc["ap_id"], {})
                parsed_assoc["floor"] = meta.get("floor") or ""
                parsed_assoc["switch_id"] = meta.get("parent_device_id") or ""
                parsed_assoc["switch_port"] = meta.get("parent_port") or ""
                if not parsed_assoc.get("vlan"):
                    parsed_assoc["vlan"] = meta.get("vlan") or 60
                association = parsed_assoc
            timeline.extend(self._parse_events_from_outputs(mac_colon, entry["ap_id"], entry["ap_ip"], entry["commands"]))

        roaming_path, diagnostics, summary = self._build_roaming_path_and_diagnosis(
            mac_colon, association, timeline, ap_meta_map
        )
        return {
            "mode": "mock",
            "mac_address": mac_colon,
            "cli_profile": cli_profile,
            "focus": focus,
            "scope": scope,
            "commands_template": cmd_specs,
            "queried_targets_count": len(per_ap_raw),
            "reachable_targets_count": len(per_ap_raw),
            "needs_credentials": False,
            "summary": summary,
            "association": association,
            "local_asset": self._lookup_local_asset(mac_colon),
            "roaming_path": roaming_path,
            "timeline": timeline,
            "diagnostics": diagnostics,
            "per_ap_results": per_ap_raw,
            "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "message": f"[模擬展示模式] 已自動執行 {len(cmd_specs)} 道無線診斷指令並完成 {mac_colon} 跨 AP 漫遊與訊號分析",
        }

    def _resolve_mac_from_db_by_ip(self, ip_str: str) -> str | None:
        """先從本地資料庫 active_bindings / client_assets 反查此 IP 對應之 MAC Address。"""
        row = self.db.fetch_one(
            "SELECT mac_address FROM active_bindings WHERE ip_address = ? AND COALESCE(mac_address, '') != '' LIMIT 1",
            (ip_str,),
        )
        if row and row.get("mac_address"):
            try:
                return normalize_mac(str(row["mac_address"]))
            except ValueError:
                pass
        row2 = self.db.fetch_one(
            "SELECT mac_address FROM client_assets WHERE ip_address = ? AND COALESCE(mac_address, '') != '' LIMIT 1",
            (ip_str,),
        )
        if row2 and row2.get("mac_address"):
            try:
                return normalize_mac(str(row2["mac_address"]))
            except ValueError:
                pass
        return None

    # ------------------------------------------------------------------
    # 主入口：透過 MAC 或 IP 一鍵自動撈取無線 AP 訊號 / 漫遊 / 斷線資訊
    # ------------------------------------------------------------------
    def trace_client_by_mac(
        self,
        *,
        mac_address: str,
        scope: str = "all_aps",
        floor: str | None = None,
        ap_id: str | None = None,
        controller_host: str | None = None,
        cli_profile: str = "instant",
        focus: str = "all",
        port: int = 22,
        username: str | None = None,
        password: str | None = None,
        operator: str = "it-admin",
    ) -> dict[str, Any]:
        query_raw = (mac_address or "").strip()
        q_type, mac_colon, query_ip = parse_client_query(query_raw)
        norm_scope = (scope or "all_aps").strip().lower()
        norm_profile = (cli_profile or "instant").strip().lower()
        if norm_profile not in ("instant", "controller"):
            norm_profile = "instant"

        aps = self.db.fetch_all(
            """
            SELECT d.switch_id, d.hostname, d.mgmt_ip, d.model, d.floor,
                   d.parent_device_id, d.parent_port, d.device_status,
                   ab.vlan
            FROM network_devices d
            LEFT JOIN active_bindings ab
              ON ab.switch_id = d.parent_device_id AND ab.switch_port = d.parent_port
            WHERE d.device_role = 'wireless_ap'
            ORDER BY d.floor, d.switch_id
            """
        )
        ap_meta_map: dict[str, dict[str, Any]] = {}
        for a in aps:
            ap_meta_map[a["switch_id"]] = a
            if a.get("hostname"):
                ap_meta_map[a["hostname"]] = a

        resolution_source: str | None = None

        if settings.is_mock:
            if q_type == "ip" and query_ip:
                demo_ip_map = {
                    "10.0.60.142": "aa:bb:cc:11:22:01",
                    "10.0.60.158": "aa:bb:cc:11:22:02",
                    "10.0.60.175": "aa:bb:cc:11:22:03",
                }
                mac_colon = demo_ip_map.get(query_ip) or self._resolve_mac_from_db_by_ip(query_ip)
                if not mac_colon:
                    digest = hashlib.md5(query_ip.encode()).hexdigest()
                    mac_colon = f"aa:bb:cc:{digest[0:2]}:{digest[2:4]}:{digest[4:6]}"
                resolution_source = "mock_ip_lookup"
            assert mac_colon is not None
            cmd_specs = build_diagnostic_commands(mac_colon, cli_profile=norm_profile, focus=focus, ip_address=query_ip)
            res = self._build_mock_trace(mac_colon, norm_profile, focus, norm_scope, aps, ap_meta_map, cmd_specs)
            res["query_input"] = query_raw
            res["query_type"] = q_type
            res["resolved_from_ip"] = query_ip
            res["resolution_source"] = resolution_source
            if query_ip and res.get("association"):
                res["association"]["client_ip"] = query_ip
                res["message"] = (
                    f"[模擬展示模式] 已透過 IP {query_ip} 自動反查 MAC {mac_colon}，"
                    f"並執行 {len(cmd_specs)} 道無線診斷指令完成跨 AP 漫遊與訊號分析"
                )
            return res

        # 正式內網模式：決定要 SSH 連線的目標清單（單一控制器/VC 或 多台 AP 平行查詢）
        targets: list[tuple[str, str]] = []  # (label_id, ip)
        if norm_scope == "controller":
            c_ip = self.discovery._safe_ipv4(controller_host or settings.ap_controller_host)
            if c_ip == "0.0.0.0":
                raise ValueError("選擇「單一控制器 / VC」模式時，請輸入控制器或 Virtual Controller 的 IP 位址")
            targets.append(("Controller/VC", c_ip))
        elif norm_scope == "single_ap" and ap_id:
            hit = next((a for a in aps if a["switch_id"] == ap_id), None)
            t_ip = self.discovery._safe_ipv4(controller_host or (hit["mgmt_ip"] if hit else ""))
            if t_ip == "0.0.0.0":
                raise ValueError(f"AP {ap_id} 尚未設定有效管理 IP，請填入該 AP IP 後再查詢")
            targets.append((ap_id, t_ip))
        else:
            filtered_aps = [
                a for a in aps
                if (not floor or floor == "all" or a.get("floor") == floor)
                and self.discovery._safe_ipv4(a.get("mgmt_ip")) != "0.0.0.0"
            ]
            # 若使用者額外填了控制器 IP 且清單沒有有效 AP，自動改連該控制器
            if not filtered_aps and controller_host and self.discovery._safe_ipv4(controller_host) != "0.0.0.0":
                targets.append(("Controller/VC", self.discovery._safe_ipv4(controller_host)))
            else:
                for a in filtered_aps[:24]:  # 單次最多平行查詢 24 台 AP，確保回應迅速
                    targets.append((a["switch_id"], str(a["mgmt_ip"])))

        # 若輸入為 IP，先嘗試從本地資料庫快速比對已知 MAC（若無，稍後透過即時 SSH 向 AP/控制器反查）
        if q_type == "ip" and query_ip:
            db_mac = self._resolve_mac_from_db_by_ip(query_ip)
            if db_mac:
                mac_colon = db_mac
                resolution_source = "local_db"

        cmd_specs = build_diagnostic_commands(mac_colon, cli_profile=norm_profile, focus=focus, ip_address=query_ip)

        ssh_user = (username or "").strip() or settings.ap_ssh_username.strip()
        ssh_pass = password if (password is not None and password != "") else settings.ap_ssh_password

        if not targets:
            return {
                "mode": "production",
                "query_input": query_raw,
                "query_type": q_type,
                "resolved_from_ip": query_ip,
                "resolution_source": resolution_source,
                "mac_address": mac_colon,
                "cli_profile": norm_profile,
                "focus": focus,
                "scope": norm_scope,
                "commands_template": cmd_specs,
                "queried_targets_count": 0,
                "reachable_targets_count": 0,
                "needs_credentials": False,
                "summary": {
                    "associated": False,
                    "current_ap": None,
                    "ap_switch_count": 0,
                    "unique_aps_touched": 0,
                    "is_ping_pong": False,
                    "disconnect_count": 0,
                    "event_count": 0,
                },
                "association": None,
                "local_asset": self._lookup_local_asset(mac_colon) if mac_colon else None,
                "roaming_path": [],
                "timeline": [],
                "diagnostics": [
                    {
                        "severity": "warning",
                        "code": "NO_VALID_AP_IP",
                        "title": "尚無可連線的 AP / 控制器管理 IP",
                        "detail": "請先確認無線 AP 清單中的管理 IP 不是 0.0.0.0，或切換為「單一控制器 / Virtual Controller IP」並輸入 IP 直接查詢。",
                        "recommendation": "可直接切換查詢範圍為「單一控制器 / VC IP」輸入 Virtual Controller 或任一主 AP 的 IP 立即執行。",
                    }
                ],
                "per_ap_results": [],
                "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "message": "尚無可連線的 AP IP；可輸入單一控制器 / VC IP 直接查詢，或複製下方自動產生的 CLI 指令使用。",
            }

        if not ssh_user or not ssh_pass:
            return {
                "mode": "production",
                "query_input": query_raw,
                "query_type": q_type,
                "resolved_from_ip": query_ip,
                "resolution_source": resolution_source,
                "mac_address": mac_colon,
                "cli_profile": norm_profile,
                "focus": focus,
                "scope": norm_scope,
                "commands_template": cmd_specs,
                "queried_targets_count": len(targets),
                "reachable_targets_count": 0,
                "needs_credentials": True,
                "summary": {
                    "associated": False,
                    "current_ap": None,
                    "ap_switch_count": 0,
                    "unique_aps_touched": 0,
                    "is_ping_pong": False,
                    "disconnect_count": 0,
                    "event_count": 0,
                },
                "association": None,
                "local_asset": self._lookup_local_asset(mac_colon) if mac_colon else None,
                "roaming_path": [],
                "timeline": [],
                "diagnostics": [
                    {
                        "severity": "warning",
                        "code": "NEEDS_CREDENTIALS",
                        "title": "請輸入 AP / 控制器 SSH 登入帳號與密碼（或設定 .env）",
                        "detail": f"已備妥 {len(cmd_specs)} 道針對 {query_raw} 的診斷指令，準備查詢 {len(targets)} 個無線目標，但尚未提供 SSH 憑證。",
                        "recommendation": "請於上方輸入一次 AP / VC 的 SSH 帳密（勾選本分頁暫存後不需重複輸入），或在 .env 設定 AP_SSH_USERNAME / AP_SSH_PASSWORD。",
                    }
                ],
                "per_ap_results": [],
                "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "message": "尚未設定 AP SSH 帳密，請於查詢列填入帳密後重試（或直接複製已產生的診斷 CLI 指令）。",
            }

        # 若使用者輸入 IP 且本地資料庫尚未有該 IP 對應 MAC：先即時平行向無線 AP / 控制器反查 IP -> MAC
        if q_type == "ip" and query_ip and not mac_colon:
            ip_probe_specs = (
                [
                    {"cmd": f"show user-table ip {query_ip}", "category": "connection", "purpose": f"以 IP {query_ip} 反查終端 MAC"},
                    {"cmd": "show arp", "category": "connection", "purpose": f"從 ARP 表比對 {query_ip} 對應之 MAC"},
                ]
                if norm_profile == "controller"
                else [
                    {"cmd": "show clients", "category": "connection", "purpose": f"從即時無線連線表以 IP {query_ip} 反查終端 MAC"},
                    {"cmd": "show arp", "category": "connection", "purpose": f"從 AP ARP 表比對 {query_ip} 對應之 MAC"},
                ]
            )

            def _probe_ip(t_id: str, t_ip: str) -> dict[str, Any]:
                try:
                    c_out = self._run_structured_ssh(
                        host=t_ip,
                        port=port,
                        username=ssh_user,
                        password=ssh_pass,
                        command_specs=ip_probe_specs,
                        timeout=10.0,
                    )
                    found_mac = None
                    for c in c_out:
                        c["matched_lines"] = [
                            ln.strip() for ln in (c["output"] or "").splitlines() if query_ip in ln
                        ]
                        if not found_mac:
                            found_mac = extract_mac_for_ip(query_ip, c["output"])
                    return {"ap_id": t_id, "ap_ip": t_ip, "status": "ok", "error": None, "found_mac": found_mac, "commands": c_out}
                except Exception as exc:
                    return {"ap_id": t_id, "ap_ip": t_ip, "status": "error", "error": str(exc), "found_mac": None, "commands": []}

            probe_results: list[dict[str, Any]] = []
            with ThreadPoolExecutor(max_workers=min(6, max(1, len(targets)))) as pool:
                futs = [pool.submit(_probe_ip, tid, tip) for tid, tip in targets]
                for f in as_completed(futs):
                    probe_results.append(f.result())

            for pr in probe_results:
                if pr.get("found_mac"):
                    mac_colon = pr["found_mac"]
                    resolution_source = f"wireless_live ({pr['ap_id']})"
                    break

            if not mac_colon:
                reach_p = sum(1 for pr in probe_results if pr["status"] == "ok")
                return {
                    "mode": "production",
                    "query_input": query_raw,
                    "query_type": q_type,
                    "resolved_from_ip": query_ip,
                    "resolution_source": None,
                    "mac_address": None,
                    "cli_profile": norm_profile,
                    "focus": focus,
                    "scope": norm_scope,
                    "commands_template": cmd_specs,
                    "queried_targets_count": len(targets),
                    "reachable_targets_count": reach_p,
                    "needs_credentials": False,
                    "summary": {
                        "associated": False,
                        "current_ap": None,
                        "ap_switch_count": 0,
                        "unique_aps_touched": 0,
                        "is_ping_pong": False,
                        "disconnect_count": 0,
                        "event_count": 0,
                    },
                    "association": None,
                    "local_asset": None,
                    "roaming_path": [],
                    "timeline": [],
                    "diagnostics": [
                        {
                            "severity": "warning",
                            "code": "IP_MAC_NOT_FOUND",
                            "title": f"無法在已連線的無線 AP / 控制器上找到 IP {query_ip} 對應之 MAC",
                            "detail": f"已查詢 {reach_p}/{len(targets)} 台目標之即時終端表與 ARP 表，皆無 {query_ip} 的在線紀錄（可能終端已斷線、DHCP 租約變更、或該 IP 屬於有線裝置）。",
                            "recommendation": "若要追查離線前的漫遊與斷線紀錄（auth-tracebuf / trail-info 僅以 MAC 索引），請從 DHCP 伺服器或終端本機取得 MAC Address 後直接輸入查詢。",
                        }
                    ],
                    "per_ap_results": [
                        {
                            "ap_id": pr["ap_id"],
                            "ap_ip": pr["ap_ip"],
                            "status": pr["status"],
                            "error": pr["error"],
                            "matched_client": False,
                            "commands": pr["commands"],
                        }
                        for pr in probe_results
                    ],
                    "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "message": f"已向 {reach_p}/{len(targets)} 台無線設備反查 IP {query_ip}，但目前查無在線終端紀錄（請改用 MAC 追查歷史斷線紀錄）。",
                }

            # 成功由即時 AP/控制器反查到 MAC，重建完整診斷指令組並進入全套追蹤！
            cmd_specs = build_diagnostic_commands(mac_colon, cli_profile=norm_profile, focus=focus, ip_address=query_ip)

        assert mac_colon is not None
        variants = mac_variants(mac_colon)

        def _query_one(t_id: str, t_ip: str) -> dict[str, Any]:
            try:
                cmd_out = self._run_structured_ssh(
                    host=t_ip,
                    port=port,
                    username=ssh_user,
                    password=ssh_pass,
                    command_specs=cmd_specs,
                    timeout=10.0,
                )
                filter_tokens = variants + ([query_ip] if query_ip else [])
                for c in cmd_out:
                    c["matched_lines"] = self._filter_mac_lines(c["output"], filter_tokens)
                assoc = self._parse_association_from_outputs(mac_colon, t_id, t_ip, cmd_out)
                evs = self._parse_events_from_outputs(mac_colon, t_id, t_ip, cmd_out)
                return {
                    "ap_id": t_id,
                    "ap_ip": t_ip,
                    "status": "ok",
                    "error": None,
                    "matched_client": bool(assoc),
                    "association": assoc,
                    "events": evs,
                    "commands": cmd_out,
                }
            except Exception as exc:
                return {
                    "ap_id": t_id,
                    "ap_ip": t_ip,
                    "status": "error",
                    "error": str(exc),
                    "matched_client": False,
                    "association": None,
                    "events": [],
                    "commands": [],
                }

        raw_results: list[dict[str, Any]] = []
        max_workers = min(6, max(1, len(targets)))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = [pool.submit(_query_one, tid, tip) for tid, tip in targets]
            for f in as_completed(futs):
                raw_results.append(f.result())

        # 排序：有查到終端連線的 AP 排最前面，其次連線成功、最後失敗
        raw_results.sort(key=lambda r: (0 if r["matched_client"] else (1 if r["status"] == "ok" else 2), r["ap_id"]))

        association: dict[str, Any] | None = None
        timeline: list[dict[str, Any]] = []
        per_ap_results: list[dict[str, Any]] = []
        reachable_count = 0

        for r in raw_results:
            if r["status"] == "ok":
                reachable_count += 1
            if r["association"] and not association:
                a_info = dict(r["association"])
                # 若是透過 Controller/VC 查到明確的 AP 名稱，改對應回實際 AP
                rep_name = a_info.get("ap_name_reported")
                if rep_name and rep_name in ap_meta_map:
                    a_info["ap_id"] = ap_meta_map[rep_name]["switch_id"]
                elif rep_name and a_info["ap_id"] == "Controller/VC":
                    a_info["ap_id"] = rep_name
                meta = ap_meta_map.get(a_info["ap_id"], {})
                a_info["floor"] = meta.get("floor") or ""
                a_info["switch_id"] = meta.get("parent_device_id") or ""
                a_info["switch_port"] = meta.get("parent_port") or ""
                if not a_info.get("vlan") and meta.get("vlan"):
                    a_info["vlan"] = meta["vlan"]
                if not a_info.get("client_ip") and query_ip:
                    a_info["client_ip"] = query_ip
                association = a_info
            timeline.extend(r["events"])
            per_ap_results.append(
                {
                    "ap_id": r["ap_id"],
                    "ap_ip": r["ap_ip"],
                    "status": r["status"],
                    "error": r["error"],
                    "matched_client": r["matched_client"],
                    "commands": r["commands"],
                }
            )

        timeline.sort(key=lambda e: e["timestamp"] if e["timestamp"] != "—" else "9999")
        roaming_path, diagnostics, summary = self._build_roaming_path_and_diagnosis(
            mac_colon, association, timeline, ap_meta_map
        )

        ip_note = f"（由 IP {query_ip} 反查）" if query_ip else ""
        self.discovery.log_audit(
            "wireless_client_trace",
            operator,
            mac_colon,
            f"無線終端連線追蹤 {mac_colon}{ip_note}（查詢 {reachable_count}/{len(targets)} 台目標，"
            f"目前 AP={summary['current_ap'] or '未在線'}，跨 AP 切換 {summary['ap_switch_count']} 次，斷線事件 {summary['disconnect_count']} 筆）",
            "warning" if (summary["is_ping_pong"] or summary["disconnect_count"] > 0) else "info",
        )

        return {
            "mode": "production",
            "query_input": query_raw,
            "query_type": q_type,
            "resolved_from_ip": query_ip,
            "resolution_source": resolution_source,
            "mac_address": mac_colon,
            "cli_profile": norm_profile,
            "focus": focus,
            "scope": norm_scope,
            "commands_template": cmd_specs,
            "queried_targets_count": len(targets),
            "reachable_targets_count": reachable_count,
            "needs_credentials": False,
            "summary": summary,
            "association": association,
            "local_asset": self._lookup_local_asset(mac_colon),
            "roaming_path": roaming_path,
            "timeline": timeline,
            "diagnostics": diagnostics,
            "per_ap_results": per_ap_results,
            "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "message": (
                f"完成查詢 {reachable_count}/{len(targets)} 台無線設備{ip_note}："
                + (
                    f"目前連於 {summary['current_ap']}，偵測到 {summary['ap_switch_count']} 次跨 AP 切換、{summary['disconnect_count']} 筆斷線事件"
                    if summary["associated"]
                    else f"目前未偵測到即時在線連線（撈出 {summary['event_count']} 筆歷史漫遊/斷線紀錄）"
                )
            ),
        }
