"""Zero-dependency built-in Web Dashboard & REST API server (Python stdlib ThreadingHTTPServer)."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urlparse

from .engine import (
    append_scan_history,
    load_scan_history,
    scan_all_devices,
    scan_device,
    summarize_scan,
)
from .models import (
    DeviceTarget,
    ScanSummary,
    parse_service_shorthand,
    save_targets_to_file,
)
from .reporters import export_csv, export_html, export_json, render_csv_text, render_html_report


_DASHBOARD_PATH = Path(__file__).parent / "dashboard.html"


class CheckerAppState:
    """Thread-safe shared state for the built-in local web server."""

    def __init__(
        self,
        targets: List[DeviceTarget],
        config_path: Optional[Path] = None,
        concurrency: int = 32,
        timeout: float = 3.0,
        ping_count: Optional[int] = None,
        demo: bool = False,
        history_file: Optional[Path] = None,
        reports_dir: Optional[Path] = None,
    ) -> None:
        self.lock = threading.RLock()
        self.targets: List[DeviceTarget] = list(targets)
        self.config_path: Optional[Path] = config_path
        self.concurrency = concurrency
        self.timeout = timeout
        self.ping_count = ping_count
        self.demo = demo
        self.history_file: Optional[Path] = history_file
        self.reports_dir: Path = reports_dir or (Path(__file__).resolve().parent.parent / "reports")
        self.latest: Optional[ScanSummary] = None
        self.history: List[Dict[str, Any]] = (
            load_scan_history(history_file, limit=30) if history_file else []
        )

    def run_full_scan(self) -> ScanSummary:
        with self.lock:
            targets_copy = list(self.targets)
        summary = asyncio.run(
            scan_all_devices(
                targets_copy,
                concurrency=self.concurrency,
                timeout=self.timeout,
                ping_count=self.ping_count,
                demo=self.demo,
            )
        )
        with self.lock:
            self.latest = summary
            if self.history_file:
                entry = append_scan_history(self.history_file, summary)
            else:
                entry = {
                    "scan_id": summary.scan_id,
                    "finished_at": summary.finished_at,
                    "duration_ms": summary.duration_ms,
                    "mode": summary.mode,
                    "devices_ok": summary.devices_ok,
                    "devices_warn": summary.devices_warn,
                    "devices_down": summary.devices_down,
                    "avg_ping_ms": summary.avg_ping_ms,
                    "network_state": (summary.local_network or {}).get("network_state", "unknown"),
                    "down_hosts": [r.host for r in summary.results if r.status == "down"],
                }
            self.history.append(entry)
            if len(self.history) > 30:
                self.history = self.history[-30:]
        return summary

    def save_offline_reports(self) -> Dict[str, str]:
        with self.lock:
            summary = self.latest
        if summary is None:
            summary = self.run_full_scan()
        stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        html_p = export_html(summary, self.reports_dir / f"health_report_{stamp}.html")
        csv_p = export_csv(summary, self.reports_dir / f"health_report_{stamp}.csv")
        json_p = export_json(summary, self.reports_dir / f"health_report_{stamp}.json")
        return {
            "dir": str(self.reports_dir.resolve()),
            "html": str(html_p.resolve()),
            "csv": str(csv_p.resolve()),
            "json": str(json_p.resolve()),
        }

    def run_single_scan(self, device_id: str) -> Dict[str, Any]:
        with self.lock:
            target = next((t for t in self.targets if t.id == device_id), None)
        if not target:
            raise KeyError(f"找不到設備：{device_id}")

        if self.demo:
            mini = asyncio.run(scan_all_devices([target], demo=True))
            report = mini.results[0]
        else:
            report = asyncio.run(
                scan_device(target, timeout=self.timeout, ping_count_override=self.ping_count)
            )

        with self.lock:
            if self.latest is None:
                self.latest = summarize_scan(
                    [report],
                    started_at=report.checked_at,
                    duration_ms=report.duration_ms,
                    mode="demo" if self.demo else "live",
                )
            else:
                updated = [report if r.id == device_id else r for r in self.latest.results]
                if not any(r.id == device_id for r in updated):
                    updated.append(report)
                self.latest = summarize_scan(
                    updated,
                    started_at=self.latest.started_at,
                    duration_ms=report.duration_ms,
                    mode=self.latest.mode,
                )
        return report.to_dict()

    def run_quick_check(self, host: str, services_spec: str) -> Dict[str, Any]:
        svcs = parse_service_shorthand(services_spec)
        target = DeviceTarget(
            id="quick-" + uuid.uuid4().hex[:6],
            name=host,
            host=host,
            group="Quick Check",
            role="ad_hoc",
            ping_enabled=True,
            ping_count=self.ping_count or 3,
            services=svcs,
        )
        report = asyncio.run(scan_device(target, timeout=self.timeout))
        return report.to_dict()

    def upsert_target(self, payload: Dict[str, Any]) -> DeviceTarget:
        with self.lock:
            raw_id = str(payload.get("id") or "").strip()
            if not raw_id:
                raw_id = f"dev-{uuid.uuid4().hex[:6]}"
            payload = dict(payload)
            payload["id"] = raw_id
            target = DeviceTarget.from_dict(payload, len(self.targets) + 1)

            replaced = False
            for idx, existing in enumerate(self.targets):
                if existing.id == target.id:
                    self.targets[idx] = target
                    replaced = True
                    break
            if not replaced:
                self.targets.append(target)

            if self.config_path and not self.demo and self.config_path.suffix.lower() != ".csv":
                save_targets_to_file(self.config_path, self.targets)
            return target

    def delete_target(self, device_id: str) -> bool:
        with self.lock:
            before = len(self.targets)
            self.targets = [t for t in self.targets if t.id != device_id]
            removed = len(self.targets) < before
            if removed and self.latest:
                remaining = [r for r in self.latest.results if r.id != device_id]
                self.latest = summarize_scan(
                    remaining,
                    started_at=self.latest.started_at,
                    duration_ms=self.latest.duration_ms,
                    mode=self.latest.mode,
                )
            if removed and self.config_path and not self.demo and self.config_path.suffix.lower() != ".csv":
                save_targets_to_file(self.config_path, self.targets)
            return removed


def create_server(state: CheckerAppState, host: str = "127.0.0.1", port: int = 8088) -> ThreadingHTTPServer:
    dashboard_bytes = _DASHBOARD_PATH.read_bytes()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            # Quiet concise log
            ts = dt.datetime.now().strftime("%H:%M:%S")
            print(f"[{ts}] {self.address_string()} {fmt % args}")

        def _send_bytes(self, code: int, content_type: str, data: bytes, extra_headers: Optional[Dict[str, str]] = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _send_json(self, code: int, payload: Any) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(code, "application/json; charset=utf-8", raw)

        def _read_json(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            body = self.rfile.read(min(length, 2 * 1024 * 1024))
            return json.loads(body.decode("utf-8"))

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path

            if path in ("/", "/index.html"):
                self._send_bytes(200, "text/html; charset=utf-8", dashboard_bytes)
                return

            if path == "/api/state":
                with state.lock:
                    payload = {
                        "mode": "demo" if state.demo else "live",
                        "config_path": str(state.config_path) if state.config_path else "",
                        "reports_dir": str(state.reports_dir.resolve()),
                        "targets": [t.to_dict() for t in state.targets],
                        "latest": state.latest.to_dict() if state.latest else None,
                        "history": list(state.history),
                    }
                self._send_json(200, payload)
                return

            if path == "/api/health":
                self._send_json(200, {"status": "ok"})
                return

            if path.startswith("/api/export/"):
                with state.lock:
                    summary = state.latest
                if summary is None:
                    summary = state.run_full_scan()
                stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
                if path == "/api/export/html":
                    data = render_html_report(summary).encode("utf-8")
                    self._send_bytes(
                        200,
                        "text/html; charset=utf-8",
                        data,
                        {"Content-Disposition": f'attachment; filename="service_health_{stamp}.html"'},
                    )
                    return
                if path == "/api/export/csv":
                    data = ("\ufeff" + render_csv_text(summary)).encode("utf-8")
                    self._send_bytes(
                        200,
                        "text/csv; charset=utf-8",
                        data,
                        {"Content-Disposition": f'attachment; filename="service_health_{stamp}.csv"'},
                    )
                    return
                if path == "/api/export/json":
                    data = json.dumps(summary.to_dict(), ensure_ascii=False, indent=2).encode("utf-8")
                    self._send_bytes(
                        200,
                        "application/json; charset=utf-8",
                        data,
                        {"Content-Disposition": f'attachment; filename="service_health_{stamp}.json"'},
                    )
                    return

            self._send_json(404, {"error": f"Not found: {path}"})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(400, {"error": f"無效的 JSON 請求：{exc}"})
                return

            try:
                if path == "/api/scan":
                    dev_id = body.get("device_id")
                    if dev_id:
                        res = state.run_single_scan(str(dev_id))
                        self._send_json(200, res)
                    else:
                        summary = state.run_full_scan()
                        self._send_json(200, summary.to_dict())
                    return

                if path == "/api/save-local":
                    saved_paths = state.save_offline_reports()
                    self._send_json(200, saved_paths)
                    return

                if path == "/api/quick-check":
                    host_val = str(body.get("host") or "").strip()
                    if not host_val:
                        self._send_json(400, {"error": "請提供 host 參數"})
                        return
                    svc_spec = str(body.get("services") or "")
                    res = state.run_quick_check(host_val, svc_spec)
                    self._send_json(200, res)
                    return

                if path == "/api/targets":
                    if not str(body.get("host") or "").strip():
                        self._send_json(400, {"error": "請提供主機/IP (host)"})
                        return
                    saved = state.upsert_target(body)
                    self._send_json(200, saved.to_dict())
                    return

                self._send_json(404, {"error": f"Not found: {path}"})
            except KeyError as exc:
                self._send_json(404, {"error": str(exc)})
            except Exception as exc:
                self._send_json(500, {"error": str(exc)})

        def do_DELETE(self) -> None:
            path = urlparse(self.path).path
            if path.startswith("/api/targets/"):
                dev_id = unquote(path[len("/api/targets/") :]).strip()
                if state.delete_target(dev_id):
                    self._send_json(200, {"deleted": dev_id})
                else:
                    self._send_json(404, {"error": f"找不到設備：{dev_id}"})
                return
            self._send_json(404, {"error": f"Not found: {path}"})

    ThreadingHTTPServer.allow_reuse_address = True
    return ThreadingHTTPServer((host, port), Handler)
