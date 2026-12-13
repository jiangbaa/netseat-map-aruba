# NetSeat Map — 企業互動式座位圖與實體網路拓撲系統（範例模板）

本專案為「**座位圖視覺化前端 + 關聯式資料庫 (PostgreSQL) + 網路設備自動探索引擎 (FastAPI)**」之完整可運作範例模板。  
預設採用 **Mock 模擬模式 (`DISCOVERY_MODE=mock`)**，不需連接實體交換器、防火牆或 DHCP 伺服器即可直接啟動操作；待部署至正式企業內網後，只需調整環境變數與設備清冊，即可無縫切換為實體自動探索掃描。

---

## 目錄結構

```text
netseat-map/
├── docker-compose.yml                         # PostgreSQL 16 + FastAPI 容器化部署範本
├── .env.example                               # Mock / Production 環境變數設定範本
├── db/
│   ├── schema.sql                             # PostgreSQL 五張核心資料表 + 索引 + 檢視表 DDL
│   └── seed.sql                               # 5F / 6F 模擬企業座位、交換器、連線與告警資料
├── templates/
│   ├── seat_import_template.csv               # Excel 盤點匯入範本（座位—人員—資訊座—Switch Port）
│   └── devices_inventory.example.yaml         # 正式環境交換器 / 防火牆 / DHCP 掃描清單
└── backend/
    ├── Dockerfile
    ├── requirements.txt
    ├── app/
    │   ├── config.py                          # 組態設定（Mock / Production 模式切換）
    │   ├── database.py                        # 資料庫層（正式環境 PostgreSQL / 本地自動 SQLite）
    │   ├── models.py                          # Pydantic API 資料模型
    │   ├── main.py                            # FastAPI REST API + 排程引擎 + 前端靜態託管
    │   ├── collectors/
    │   │   ├── base.py                        # 交換器與 ARP/DHCP 採集器抽象介面
    │   │   ├── mock_collector.py              # 模擬探索採集器（無實機連線測試用）
    │   │   ├── netmiko_collector.py           # 正式環境 SSH 採集器（Aruba CX / Cisco IOS）
    │   │   ├── snmp_collector.py              # 正式環境 SNMPv3 輪詢範本
    │   │   └── dhcp_firewall_collector.py     # 正式環境 Palo Alto XML API / Windows DHCP
    │   └── services/
    │       ├── discovery_service.py           # Switch Port -> MAC -> IP 關聯寫入與異常比對
    │       └── webhook_alert.py               # 未授權 MAC / 異常告警 Webhook 推播
    └── static/
        └── index.html                         # 離線可用互動式座位圖網頁（免外網 CDN）
```

---

## 快速啟動（目前測試環境：Mock 範例模式）

### 方式一：本機 Python 直接啟動（免 Docker、免安裝 PostgreSQL）

```bash
cd netseat-map/backend
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

啟動後開啟 `http://localhost:8000`，系統會自動建立本地 SQLite 模擬資料庫並匯入 5F / 6F 範例資料（API 文件位於 `/docs`）。

### 方式二：Docker Compose（完整 PostgreSQL 16 + FastAPI 環境）

```bash
cd netseat-map
cp .env.example .env
docker compose up -d --build
```

PostgreSQL 容器啟動時會自動執行 `db/schema.sql` 與 `db/seed.sql`。

---

## 切換至正式環境執行實際掃描（上線檢核清單）

1. **準備基礎盤點資料**
   - 依 `templates/seat_import_template.csv` 格式整理各樓層的「座位編號—人員/分機—牆面資訊座編號—Switch/Port—核准 MAC」。
   - 可透過網頁介面或 `POST /api/import/csv` 批次匯入資料庫，並上傳各樓層平面圖（PNG/SVG）。
2. **建立網路設備掃描清冊**
   - 複製 `templates/devices_inventory.example.yaml` 為 `devices_inventory.yaml`，填入實際的 Aruba CX / Cisco / D-Link 交換器管理 IP 與廠牌類型（`aruba_aoscx` / `cisco_ios`）。
   - 啟用 `palo_alto_firewall` 或 `windows_dhcp` 區塊以補齊 `MAC <-> IP` 對應。
3. **設定正式環境憑證並切換模式**
   - 編輯 `.env`，將 `DISCOVERY_MODE=production`、`DATABASE_URL=postgresql://...`，並填入專用唯讀/維運服務帳號（`SWITCH_SSH_USERNAME`、`PALO_ALTO_API_KEY`、`ALERT_WEBHOOK_URL` 等）。
4. **執行首次探索驗證**
   - 重啟服務後，透過介面點擊「立即掃描」或呼叫 `POST /api/discovery/scan`，確認 `active_bindings` 正確寫入各 Port 的即時狀態、LLDP 鄰居、MAC 與 IP，以及 `audit_logs` 稽核紀錄正常產生。
