# 本機離線版：多設備併發 Ping 與企業服務健康巡檢工具

專為 **本機直接執行、網路中斷或內網異常時緊急排障** 所設計的跨平台獨立工具（Windows / Linux / macOS）：

- **100% 離線可用、免安裝套件**：僅使用 Python 3.9+ 標準函式庫，前端無任何外部 CDN / 字型依賴；預設綁定 `127.0.0.1`，即使拔除網路線或外部網路全斷也能在本機正常啟動。
- **內建「本機網路自我診斷與異常研判」**：每次掃描同步檢查本機網卡 IP、預設閘道（Default Gateway）Ping 連通性與系統 DNS，第一時間區分「本機斷線／存取埠異常」、「核心路由中斷」或「主機在線但 AD/DHCP/DNS/Web/DB 服務異常」。
- **本機離線留存證據**：自動將每次巡檢紀錄寫入本機 `history/scan_history.jsonl`（重開機不遺失），並支援一鍵或異常自動存檔帶時間戳記之 **HTML / CSV (Excel) / JSON** 報告至 `reports/`。
- **雙擊即用**：內附 Windows `.bat` 與 Linux/macOS `.sh` 一鍵啟動檔，亦提供 `build_windows_exe.bat` 可打包為免裝 Python 的單一 `ServiceChecker.exe`。

---

## 一鍵本機啟動（最簡單）

將整個 `service_checker/` 資料夾複製到本機電腦（或隨身碟），把 `targets.example.json` 複製為 `targets.json` 並填入內網設備 IP：

### Windows 使用者
- **雙擊 [`start_web.bat`](start_web.bat)**：於本機 `http://127.0.0.1:8088` 啟動離線 Web 巡檢儀表板並自動開啟瀏覽器。
- **雙擊 [`start_cli.bat`](start_cli.bat)**：立即執行一次全體併發巡檢、顯示終端機總表與異常研判，並自動將 HTML / CSV / JSON 存至 `reports\` 後開啟報告。
- **（選用）打包免裝 Python 單檔 EXE**：執行 [`build_windows_exe.bat`](build_windows_exe.bat) 產生 `dist\ServiceChecker.exe`，即可放進隨身碟在任何斷網 Windows 電腦直接執行。

### Linux / macOS 使用者
```bash
# 啟動本機 Web 巡檢儀表板（自動開瀏覽器）
./start_web.sh

# 執行本機 CLI 巡檢並存檔至 reports/
./start_cli.sh
```

---

## 支援檢查項目

| 類別 | 檢查內容與協定層驗證 |
| :--- | :--- |
| **本機網路自我診斷** | 自動偵測本機 IPv4、預設閘道 IP 與閘道 Ping 連通性、系統 DNS，並依據巡檢結果產出異常根因研判提示。 |
| **ICMP Ping** | 跨平台呼叫原生 `ping`（支援 Windows 繁中／英文、Linux、macOS），計算 **Min / Avg / Max 延遲 (ms)**、**Jitter (ms)**、**封包遺失率 (%)**。 |
| **AD (Active Directory)** | 併發檢測 **LDAP (389)**（發送真實 LDAPv3 RootDSE 查詢並提取 `DC=...`）、**LDAPS (636)**（TLS 握手與憑證到期天數）、**Kerberos (88)**、**SMB/SYSVOL (445)**。 |
| **DNS** | 純 Python 實作 **RFC 1035 DNS 封包查詢**（UDP/TCP 53），支援 `A / AAAA / SRV / MX / TXT / NS / PTR`，回報 RCODE、解析結果與延遲。 |
| **DHCP** | 支援 `auto`（RFC 2131 UDP 67 探測 + 輔助管理埠如 `135,445` / Kea `8000`）、`discover`（真實 DHCPDISCOVER → DHCPOFFER 租約驗證）、`tcp`（管理埠）。 |
| **Web (HTTP/HTTPS)** | 驗證狀態碼、回應時間、內容關鍵字（`keyword`），並針對 HTTPS 解析 **TLS 版本與 SSL 憑證到期剩餘天數**（支援內網自簽憑證）。 |
| **DB (資料庫)** | 免帳密執行協定層握手：**PostgreSQL (5432)**、**MySQL/MariaDB (3306 含版本)**、**MSSQL (1433 TDS 含版本)**、**Redis (6379 `PING` → `+PONG`/`-NOAUTH`)**、**Oracle (1521 TNS)**、**MongoDB (27017 `OP_MSG`)**。 |
| **自訂 TCP Port** | 單埠或多埠併發檢查（例：`22,80,443,3389,5985`），支援 Banner 擷取與 TLS 憑證檢查。 |

---

## 進階指令範例

```bash
# 1. 本機啟動 Web 儀表板（模擬企業環境快速預覽）
python3 service_checker.py --demo --web --open

# 2. 斷網/異常排查：每 15 秒輪詢，只要偵測到任何設備 DOWN 或本機斷線即自動存檔至 reports/
python3 service_checker.py -c targets.json --watch 15 --save-on-outage

# 3. 載入 Excel 維護的 CSV 清單巡檢並輸出離線報告
python3 service_checker.py -c targets.example.csv --save-dir reports --open

# 4. 免設定檔快速同時測試多台主機與指定服務
python3 service_checker.py --targets 10.10.1.10,10.10.1.20,10.10.3.50 --services "ad;dns:corp.local;tcp:22,3389"
```

---

## 常用 CLI 參數一覽

| 參數 | 說明 |
| :--- | :--- |
| `-c, --config <path>` | 指定設備清單檔（`.json` / `.csv` / `.yaml`） |
| `--web` / `--host` / `--port` | 啟動本機 Web 儀表板（預設 `127.0.0.1:8088`，無防火牆彈窗） |
| `--open` | 自動以本機瀏覽器開啟 Web 儀表板或匯出的 HTML 報告 |
| `--save-dir <dir>` | 自動將帶時間戳記之 HTML / CSV / JSON 報告存入本機資料夾 |
| `--save-on-outage` | 僅在偵測到設備 `DOWN` 或本機斷網時自動存檔留存證據 |
| `--watch <sec>` | CLI 持續輪詢間隔秒數 |
| `--no-history` | 停用寫入本機 `history/scan_history.jsonl` |
| `--targets` / `--services` / `--ports` | 免設定檔快速指定多台主機與服務 |
| `--demo` | 使用模擬企業環境資料測試 |
