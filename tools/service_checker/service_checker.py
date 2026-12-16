#!/usr/bin/env python3
"""
Standalone Local / Offline Multi-Device Ping & Enterprise Service Health Checker
專為「本機直接執行、網路中斷或異常時離線排障」設計：
  - 純 Python 3.9+ 標準函式庫，零外部網路/CDN 依賴、免 pip install
  - 內建「本機網卡 / 預設閘道 / 系統 DNS 自我診斷」與異常根因研判
  - Web 儀表板預設綁定 127.0.0.1（即使拔除網路線或網卡停用也能正常啟動）
  - 自動將每次巡檢紀錄保存於本機 history/scan_history.jsonl，異常時可自動存檔至 reports/
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import List, Optional

from checker import __version__
from checker.engine import append_scan_history, build_demo_targets, scan_all_devices
from checker.models import (
    DeviceTarget,
    load_targets_from_file,
    parse_service_shorthand,
)
from checker.reporters import (
    export_csv,
    export_html,
    export_json,
    format_terminal_report,
)
from checker.web_server import CheckerAppState, create_server


def _app_base_dir() -> Path:
    """Return directory of script (or PyInstaller executable) for portable local storage."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="service_checker.py",
        description="本機離線版：多設備併發 Ping 與企業服務（AD / DHCP / DNS / Web / DB / TCP）健康巡檢工具",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""使用範例：
  1. 本機啟動 Web 儀表板並自動開啟瀏覽器（預設 127.0.0.1:8088，斷網亦可執行）：
     python service_checker.py --web --open

  2. 本機體驗模擬巡檢（CLI 報表 + 自動本機網路診斷）：
     python service_checker.py --demo

  3. 載入設定檔巡檢並自動存檔至本機 ./reports/（HTML + CSV + JSON）並開啟報告：
     python service_checker.py -c targets.json --save-dir reports --open

  4. 斷線排查：持續每 15 秒監控並在偵測到異常(DOWN)時自動存檔留存證據：
     python service_checker.py -c targets.json --watch 15 --save-on-outage

  5. 免設定檔快速檢查多台主機與服務：
     python service_checker.py --targets 10.10.1.10,10.10.1.20 --services "ad;dns:corp.local;tcp:22,3389"
""",
    )
    p.add_argument("-c", "--config", type=str, default=None, help="設備清單設定檔路徑（支援 .json / .csv / .yaml）")
    p.add_argument("--targets", type=str, default=None, help="快速指定多台主機/IP（逗號分隔，例：10.0.0.1,10.0.0.2）")
    p.add_argument(
        "--services",
        type=str,
        default="",
        help="搭配 --targets 使用的服務檢查規格（例：ad;dns:corp.local;dhcp;web:443;db:postgresql:5432;tcp:22,3389）",
    )
    p.add_argument("--ports", type=str, default="", help="搭配 --targets 快速檢查 TCP 埠（逗號分隔，例：22,80,443,3389）")
    p.add_argument("--no-ping", action="store_true", help="停用 ICMP Ping，只執行服務檢查")
    p.add_argument("--ping-count", type=int, default=None, help="每台設備 Ping 封包次數（預設依設定檔，通常為 4）")
    p.add_argument("--timeout", type=float, default=3.0, help="單項檢查逾時秒數（預設 3.0）")
    p.add_argument("--concurrency", type=int, default=32, help="同時併發掃描的最大設備數（預設 32）")
    p.add_argument("--demo", action="store_true", help="使用內建企業環境模擬資料（免實機測試）")

    # Local Web UI & Offline Output
    p.add_argument("--web", action="store_true", help="啟動本機 Web 巡檢儀表板伺服器")
    p.add_argument("--host", type=str, default="127.0.0.1", help="Web 監聽位址（預設 127.0.0.1 純本機，免防火牆彈窗）")
    p.add_argument("--port", type=int, default=8088, help="Web 連接埠（預設 8088）")
    p.add_argument("--open", action="store_true", help="自動以本機瀏覽器開啟 Web 儀表板或匯出的 HTML 報告")
    p.add_argument("--watch", type=int, default=0, help="CLI 持續監控間隔秒數（0 表示只執行一次）")
    p.add_argument("--html", type=str, default=None, help="匯出獨立互動式 HTML 報告路徑")
    p.add_argument("--csv", type=str, default=None, help="匯出 Excel 相容 CSV 報告路徑")
    p.add_argument("--json", type=str, default=None, help="匯出 JSON 報告路徑")
    p.add_argument("--save-dir", type=str, default=None, help="自動將帶時間戳記之 HTML/CSV/JSON 報告存入指定本機資料夾")
    p.add_argument("--save-on-outage", action="store_true", help="當偵測到任何設備異常 (DOWN) 或本機斷線時，自動儲存離線報告至 reports/")
    p.add_argument("--no-history", action="store_true", help="停用寫入本機 history/scan_history.jsonl 歷史紀錄")
    p.add_argument("--compact", action="store_true", help="精簡終端輸出（僅顯示總覽與異常項目明細）")
    p.add_argument("--no-color", action="store_true", help="停用終端 ANSI 顏色輸出")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _resolve_targets(args: argparse.Namespace) -> tuple[List[DeviceTarget], Optional[Path]]:
    if args.targets:
        hosts = [h.strip() for h in args.targets.split(",") if h.strip()]
        svc_specs = args.services
        if args.ports:
            port_part = f"tcp:{args.ports}"
            svc_specs = f"{svc_specs};{port_part}" if svc_specs else port_part
        base_svcs = parse_service_shorthand(svc_specs)
        targets = [
            DeviceTarget(
                id=f"cli-{idx:03d}",
                name=h,
                host=h,
                group="CLI Targets",
                role="server",
                ping_enabled=not args.no_ping,
                ping_count=args.ping_count or 4,
                services=list(base_svcs),
            )
            for idx, h in enumerate(hosts, start=1)
        ]
        return targets, None

    if args.config:
        cfg_path = Path(args.config)
        targets = load_targets_from_file(cfg_path)
        if args.no_ping:
            for t in targets:
                t.ping_enabled = False
        return targets, cfg_path

    if args.demo:
        return build_demo_targets(), None

    base_dir = _app_base_dir()
    for candidate in ("targets.json", "targets.csv", "targets.example.json"):
        p = base_dir / candidate
        if p.exists():
            print(f"[INFO] 自動載入本機清單：{p}")
            targets = load_targets_from_file(p)
            if args.no_ping:
                for t in targets:
                    t.ping_enabled = False
            return targets, p

    print("[INFO] 找不到本機設備清單，自動啟用 --demo 模擬清單。", file=sys.stderr)
    args.demo = True
    return build_demo_targets(), None


def _export_reports(summary, args: argparse.Namespace, reports_dir: Path) -> Optional[Path]:
    last_html: Optional[Path] = None
    if args.html:
        last_html = export_html(summary, args.html)
        print(f"[EXPORT] HTML 報告已儲存：{last_html.resolve()}")
    if args.csv:
        p = export_csv(summary, args.csv)
        print(f"[EXPORT] CSV 報告已儲存：{p.resolve()}")
    if args.json:
        p = export_json(summary, args.json)
        print(f"[EXPORT] JSON 報告已儲存：{p.resolve()}")

    need_auto_save = bool(args.save_dir) or (
        args.save_on_outage
        and (
            summary.devices_down > 0
            or (summary.local_network or {}).get("network_state") == "offline"
        )
    )
    if need_auto_save:
        out_dir = Path(args.save_dir) if args.save_dir else reports_dir
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        tag = "OUTAGE_" if summary.devices_down > 0 else ""
        h_p = export_html(summary, out_dir / f"{tag}health_report_{stamp}.html")
        c_p = export_csv(summary, out_dir / f"{tag}health_report_{stamp}.csv")
        j_p = export_json(summary, out_dir / f"{tag}health_report_{stamp}.json")
        last_html = h_p
        print(f"[OFFLINE SAVE] 已自動留存離線報告：{h_p.resolve()} (含 CSV / JSON)")

    return last_html


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    base_dir = _app_base_dir()
    history_file = None if args.no_history else (base_dir / "history" / "scan_history.jsonl")
    reports_dir = Path(args.save_dir) if args.save_dir else (base_dir / "reports")

    try:
        targets, cfg_path = _resolve_targets(args)
    except Exception as exc:
        print(f"[ERROR] 載入目標清單失敗：{exc}", file=sys.stderr)
        return 2

    if not targets:
        print("[ERROR] 目標設備清單為空。", file=sys.stderr)
        return 2

    if args.web:
        state = CheckerAppState(
            targets=targets,
            config_path=cfg_path,
            concurrency=args.concurrency,
            timeout=args.timeout,
            ping_count=args.ping_count,
            demo=args.demo,
            history_file=history_file,
            reports_dir=reports_dir,
        )
        print(f"[INFO] 正在執行本機初次併發巡檢（共 {len(targets)} 台設備，模式：{'DEMO' if args.demo else 'LIVE'}）...")
        summary = state.run_full_scan()
        _export_reports(summary, args, reports_dir)

        server = create_server(state, host=args.host, port=args.port)
        display_host = "127.0.0.1" if args.host in ("0.0.0.0", "") else args.host
        url = f"http://{display_host}:{args.port}"
        print(f"[READY] 本機 Web 巡檢儀表板已啟動：{url}")
        print(f"[INFO] 歷史紀錄檔案：{history_file if history_file else '停用'}")
        print("[INFO] 即使外部網路中斷，本工具仍可透過 127.0.0.1 正常操作。按 Ctrl+C 結束。")

        if args.open:
            threading.Timer(0.6, lambda: webbrowser.open(url)).start()

        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n[INFO] 已停止本機 Web 伺服器。")
            server.server_close()
        return 0

    # CLI One-Shot or Watch Mode
    try:
        while True:
            summary = asyncio.run(
                scan_all_devices(
                    targets,
                    concurrency=args.concurrency,
                    timeout=args.timeout,
                    ping_count=args.ping_count,
                    demo=args.demo,
                )
            )
            if history_file:
                append_scan_history(history_file, summary)

            if args.watch > 0:
                print("\033[2J\033[H", end="")
            print(
                format_terminal_report(
                    summary,
                    verbose=not args.compact,
                    use_color=not args.no_color,
                )
            )
            saved_html = _export_reports(summary, args, reports_dir)
            if args.open and saved_html and args.watch <= 0:
                webbrowser.open(saved_html.resolve().as_uri())

            if args.watch <= 0:
                return 1 if summary.devices_down > 0 else 0
            print(f"[WATCH] 將於 {args.watch} 秒後再次巡檢（按 Ctrl+C 結束）...")
            time.sleep(args.watch)
    except KeyboardInterrupt:
        print("\n[INFO] 使用者中斷巡檢。")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
