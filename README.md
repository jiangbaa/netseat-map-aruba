# NetSeat Map — 企業網路座位與 L2/L3 實體拓撲系統

將實體空間座位平面圖與底層 L2/L3 網路架構雙向綁定的開源/自架網管維運系統。  
預設採用 **Mock 通用模擬模式 (`DISCOVERY_MODE=mock`)**，不需連接實體設備即可直接啟動體驗；部署至正式內網後，只需填寫本地 `.env` 與 `devices_inventory.yaml`（皆已加入 `.gitignore` 避免敏感資訊外洩），並匯入平面圖與 CSV 座位清冊，即可無縫切換為正式自動探索模式。

---

## 六大核心功能模組

1. **空間與座位圖視覺化（Seat & Floorplan Mapping）**
   - 支援各樓層/區域上傳 **PNG / JPG / SVG / CAD (`.dxf`)** 平面圖並持久化儲存（內建純 Python DXF 自動轉 SVG）。
   - 支援拖拉調整座位座標、標註資訊插座（Wall Jack）與跳線面板位置（Patch Panel）、無線 AP 涵蓋圖層與部門 / VLAN / 狀態多維度篩選。
2. **自動網路探索與 L2/L3 拓撲繪製（Auto-Discovery & Topology）**
   - 互動式 **L2/L3 實體拓撲圖**，呈現邊界防火牆、核心交換器、接入交換器、無線 AP 與伺服器階層連線。
   - 內建多協定採集器介面（SSH / REST API、SNMPv3、LLDP/FDB、防火牆 ARP API、DHCP/AD 目錄同步），自動串聯 `MAC ↔ IP ↔ Switch Port ↔ 座位 ↔ 人員` 並支援排程動態更新。
3. **資產與連線狀態即時監控（Real-time Monitoring & Status）**
   - 座位圖、L2/L3 拓撲與交換器實體埠面板同步顯示紅／黃／綠／灰／阻斷燈號。
   - **雙向快速搜尋**：輸入姓名、分機、座位、資訊座、IP、MAC 或 Port 瞬間定位；點擊交換器面板任意埠位也可秒速跳轉至對應座位。
   - **流量與瓶頸預警**：支援串接 NMS 監控 API 追蹤鏈路頻寬利用率與封包遺失率，達門檻即標示預警。
4. **遠端控制與故障排除（Troubleshooting & Port Control）**
   - 一鍵執行 **Port Enable/Disable (`shutdown`/`no shutdown`)**、**PoE 供電重啟（IP Phone / 無線 AP）**、**VLAN 切換**，並提供 CLI 指令預覽。
   - **根因分析與影響評估（RCA / Blast Radius）**：點選任一網路設備即可計算並反白受影響的下游設備、AP、座位與部門範圍，並支援模擬斷線演練。
5. **資安控管與異動稽核（Security & Audit Logs）**
   - **非法設備偵測（Rogue Device Detection）**：偵測未授權 MAC、空位非法接入與異常設備，支援一鍵關閉阻斷、隔離至 Quarantine VLAN 或啟用 **Auto-Block 自動阻斷策略**。
   - **歷史軌跡與集中日誌轉發**：完整記錄插拔、IP 變更與座位異動（`device_history`），稽核事件支援以 **GELF 1.1 (HTTP/UDP)** 轉發至集中式日誌伺服器，並支援拓撲總表、歷史軌跡、稽核日誌 CSV 報表匯出。
6. **資產合約管理與 Client 硬體／硬碟健康度監控（Asset Lifecycle & Client Disk Health）**
   - **伺服器與網路設備資產清冊**：記錄設備序號（S/N）、財產編號、購買日期、原廠保固與維護合約廠商／編號／到期日，自動計算到期倒數並支援一鍵發送合約到期通知與 CSV 匯出。
   - **Client 端電腦硬體與 S.M.A.R.T. 硬碟健康監控**：納管各座位電腦之廠牌型號、序號、CPU、RAM、HDD/SSD、剩餘壽命（%）、溫度、壞軌／讀寫錯誤數與通電時數；提供免裝第三方軟體的 Windows AD GPO 派送腳本 [`scripts/collect_client_inventory.ps1`](scripts/collect_client_inventory.ps1)（自動上報至 `POST /api/clients/report`），亦可整合 Zabbix Agent 2 原生 S.M.A.R.T. 監控。

---

## 快速啟動

### 方式一：本機 Python 直接啟動（免安裝資料庫）

```bash
cd backend
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8006 --reload
```

開啟 `http://localhost:8006`（API 文件：`http://localhost:8006/docs`）。

### 方式二：Docker Compose（PostgreSQL 16 + FastAPI）

```bash
cp .env.example .env
cp templates/devices_inventory.example.yaml devices_inventory.yaml
# 編輯 .env 與 devices_inventory.yaml 填入實際內網設備資訊（勿提交至公開版控）
docker compose up -d --build
```
