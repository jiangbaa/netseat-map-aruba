"""Terminal ANSI table printer and HTML / CSV / JSON report exporters."""

from __future__ import annotations

import csv
import html
import json
import os
import sys
import unicodedata
from pathlib import Path
from typing import List

from .models import DeviceCheckReport, ScanSummary


# ============================================================================
# Terminal Display Helpers (CJK-width aware + Windows ANSI safe)
# ============================================================================

def _enable_windows_ansi() -> bool:
    if not sys.platform.startswith("win"):
        return sys.stdout.isatty()
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            return True
    except Exception:
        pass
    return False


def _display_width(text: str) -> int:
    w = 0
    for ch in text:
        if unicodedata.east_asian_width(ch) in ("F", "W"):
            w += 2
        else:
            w += 1
    return w


def _pad_cjk(text: str, width: int) -> str:
    cur = _display_width(text)
    if cur >= width:
        # Truncate gracefully
        out = []
        acc = 0
        for ch in text:
            cw = 2 if unicodedata.east_asian_width(ch) in ("F", "W") else 1
            if acc + cw > width - 1:
                out.append("…")
                acc += 1
                break
            out.append(ch)
            acc += cw
        return "".join(out) + (" " * max(0, width - acc))
    return text + (" " * (width - cur))


def format_terminal_report(summary: ScanSummary, verbose: bool = True, use_color: bool = True) -> str:
    color_on = use_color and _enable_windows_ansi() and (os.environ.get("NO_COLOR") is None)

    def c(code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color_on else text

    def badge(status: str) -> str:
        if status == "ok":
            return c("1;32", "[正常 OK  ]")
        if status == "warn":
            return c("1;33", "[預警 WARN]")
        if status == "skipped":
            return c("90", "[略過 SKIP]")
        return c("1;31", "[異常 DOWN]")

    lines: List[str] = []
    bar = "=" * 98
    lines.append(c("1;36", bar))
    title = f" 多設備 Ping 與企業服務健康巡檢報告  |  模式: {summary.mode.upper()}  |  耗時: {summary.duration_ms:.0f}ms"
    lines.append(c("1;36", title))
    lines.append(f" 掃描時間: {summary.finished_at}   掃描編號: {summary.scan_id}")
    lines.append(
        " 設備統計: "
        + f"共 {summary.total_devices} 台  "
        + c("32", f"正常 {summary.devices_ok}")
        + " / "
        + c("33", f"預警 {summary.devices_warn}")
        + " / "
        + c("31", f"異常 {summary.devices_down}")
        + f"   |   服務檢查: 共 {summary.total_services} 項 ("
        + c("32", f"OK {summary.services_ok}")
        + ", "
        + c("33", f"WARN {summary.services_warn}")
        + ", "
        + c("31", f"DOWN {summary.services_down}")
        + ")"
        + (f"   |   平均 Ping: {summary.avg_ping_ms}ms" if summary.avg_ping_ms is not None else "")
    )
    if summary.local_network:
        ln = summary.local_network
        ips_txt = ", ".join(ln.get("local_ips") or []) or "無有效 IP"
        gw_txt = ln.get("default_gateway") or "無"
        dns_txt = ", ".join(ln.get("dns_servers") or []) or "未偵測"
        ns = ln.get("network_state", "unknown")
        ns_color = "32" if ns == "ok" else ("33" if ns == "degraded" else "1;31")
        lines.append(
            f" 本機診斷: {c(ns_color, ln.get('summary', ns))}  |  本機 IP: {ips_txt}  |  閘道: {gw_txt}  |  DNS: {dns_txt}"
        )
    if summary.diagnosis:
        for hint in summary.diagnosis:
            is_alert = any(k in hint for k in ("中斷", "離線", "異常", "失敗"))
            lines.append(c("1;31" if is_alert else "33", f" 研判提示: {hint}"))
    lines.append(c("1;36", bar))

    hdr = (
        f"{_pad_cjk('狀態', 12)} "
        f"{_pad_cjk('設備名稱', 24)} "
        f"{_pad_cjk('主機 / IP', 16)} "
        f"{_pad_cjk('Ping (Avg/Jitter/Loss)', 24)} "
        f"服務狀態摘要"
    )
    lines.append(c("1", hdr))
    lines.append("-" * 98)

    for dev in summary.results:
        if not dev.ping.enabled:
            ping_str = "未啟用"
        elif dev.ping.status == "down":
            ping_str = c("31", f"DOWN ({dev.ping.packet_loss_pct:.0f}% loss)")
        else:
            avg_s = f"{dev.ping.avg_ms:.1f}ms" if dev.ping.avg_ms is not None else "-"
            jit_s = f"±{dev.ping.jitter_ms:.1f}" if dev.ping.jitter_ms is not None else ""
            loss_s = f"{dev.ping.packet_loss_pct:.0f}%"
            raw_p = f"{avg_s} {jit_s} / {loss_s}"
            ping_str = c("33", raw_p) if dev.ping.status == "warn" else c("32", raw_p)

        svc_tags = []
        for s in dev.services:
            if s.status == "ok":
                svc_tags.append(c("32", f"✓{s.name}"))
            elif s.status == "warn":
                svc_tags.append(c("33", f"!{s.name}"))
            elif s.status == "skipped":
                svc_tags.append(c("90", f"-{s.name}"))
            else:
                svc_tags.append(c("31", f"✗{s.name}"))
        svc_summary = "  ".join(svc_tags) if svc_tags else c("90", "(僅 Ping)")

        # Because ping_str may contain ANSI codes, pad manually based on raw text length
        raw_ping = (
            "未啟用"
            if not dev.ping.enabled
            else (
                f"DOWN ({dev.ping.packet_loss_pct:.0f}% loss)"
                if dev.ping.status == "down"
                else f"{(f'{dev.ping.avg_ms:.1f}ms' if dev.ping.avg_ms is not None else '-')} {(f'±{dev.ping.jitter_ms:.1f}' if dev.ping.jitter_ms is not None else '')} / {dev.ping.packet_loss_pct:.0f}%"
            )
        )
        ping_pad = " " * max(1, 24 - _display_width(raw_ping))

        lines.append(
            f"{badge(dev.status)}  "
            f"{_pad_cjk(dev.name, 24)} "
            f"{_pad_cjk(dev.host, 16)} "
            f"{ping_str}{ping_pad}"
            f"{svc_summary}"
        )

        if verbose:
            if dev.ping.enabled and dev.ping.status != "ok":
                lines.append(f"             └─ Ping: {dev.ping.message}")
            for s in dev.services:
                if s.status != "ok" or verbose:
                    icon = "✓" if s.status == "ok" else ("!" if s.status == "warn" else ("-" if s.status == "skipped" else "✗"))
                    lat = f"{s.latency_ms:.1f}ms" if s.latency_ms is not None else "-"
                    detail_line = f"             └─ [{s.type.upper()}] {icon} {s.name} ({lat}): {s.message}"
                    if s.status in ("down", "error"):
                        lines.append(c("31", detail_line))
                    elif s.status == "warn":
                        lines.append(c("33", detail_line))
                    else:
                        lines.append(c("90", detail_line))

    lines.append("-" * 98)
    return "\n".join(lines)


# ============================================================================
# JSON Exporter
# ============================================================================

def export_json(summary: ScanSummary, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(summary.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
    return p


# ============================================================================
# CSV Exporter (UTF-8 with BOM for clean Windows Excel Chinese support)
# ============================================================================

def render_csv_text(summary: ScanSummary) -> str:
    import io

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "掃描時間",
            "群組",
            "設備編號",
            "設備名稱",
            "主機/IP",
            "角色",
            "整體狀態",
            "Ping 狀態",
            "Ping Min (ms)",
            "Ping Avg (ms)",
            "Ping Max (ms)",
            "Jitter (ms)",
            "封包遺失 (%)",
            "檢查項目",
            "服務類型",
            "埠號",
            "服務狀態",
            "服務延遲 (ms)",
            "詳細訊息",
        ]
    )

    for dev in summary.results:
        base_cols = [
            dev.checked_at,
            dev.group,
            dev.id,
            dev.name,
            dev.host,
            dev.role,
            dev.status.upper(),
            dev.ping.status.upper(),
            "" if dev.ping.min_ms is None else dev.ping.min_ms,
            "" if dev.ping.avg_ms is None else dev.ping.avg_ms,
            "" if dev.ping.max_ms is None else dev.ping.max_ms,
            "" if dev.ping.jitter_ms is None else dev.ping.jitter_ms,
            dev.ping.packet_loss_pct if dev.ping.enabled else "",
        ]
        if not dev.services:
            writer.writerow(base_cols + ["ICMP Ping", "ping", "", dev.ping.status.upper(), dev.ping.avg_ms or "", dev.ping.message])
        else:
            for s in dev.services:
                writer.writerow(
                    base_cols
                    + [
                        s.name,
                        s.type.upper(),
                        "" if s.port is None else s.port,
                        s.status.upper(),
                        "" if s.latency_ms is None else s.latency_ms,
                        s.message,
                    ]
                )
    return buf.getvalue()


def export_csv(summary: ScanSummary, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    # utf-8-sig writes UTF-8 BOM so Microsoft Excel displays Traditional Chinese properly
    p.write_text(render_csv_text(summary), encoding="utf-8-sig", newline="")
    return p


# ============================================================================
# Standalone Self-Contained HTML Report Exporter
# ============================================================================

def render_html_report(summary: ScanSummary) -> str:
    esc = html.escape
    rows_html: List[str] = []

    for dev in summary.results:
        st_cls = f"st-{dev.status}"
        st_label = {"ok": "正常 OK", "warn": "預警 WARN", "down": "異常 DOWN"}.get(dev.status, dev.status.upper())

        if not dev.ping.enabled:
            ping_cell = '<span class="muted">未啟用</span>'
        elif dev.ping.status == "down":
            ping_cell = f'<div class="ping-down">100% 遺失</div><div class="sub">{esc(dev.ping.message)}</div>'
        else:
            avg = f"{dev.ping.avg_ms:.1f} ms" if dev.ping.avg_ms is not None else "-"
            mm = f"{dev.ping.min_ms:.1f}/{dev.ping.max_ms:.1f}" if dev.ping.min_ms is not None else "-"
            jit = f"±{dev.ping.jitter_ms:.1f} ms" if dev.ping.jitter_ms is not None else "-"
            loss = f"{dev.ping.packet_loss_pct:.0f}%"
            ping_cell = (
                f'<div class="mono"><strong>{avg}</strong> <span class="muted">({jit})</span></div>'
                f'<div class="sub mono">min/max: {mm} ms · loss: {loss}</div>'
            )

        svc_items = []
        for s in dev.services:
            s_cls = f"pill-{s.status}"
            lat = f"{s.latency_ms:.1f}ms" if s.latency_ms is not None else "-"
            svc_items.append(
                f'<div class="svc-row">'
                f'<span class="pill {s_cls}">{esc(s.type.upper())} · {esc(s.name)}</span>'
                f'<span class="svc-msg">{esc(s.message)}</span>'
                f'<span class="svc-lat mono">{lat}</span>'
                f"</div>"
            )
        svc_cell = "".join(svc_items) if svc_items else '<span class="muted">僅執行 ICMP Ping</span>'

        rows_html.append(
            f'<tr data-status="{esc(dev.status)}" data-group="{esc(dev.group)}" data-search="{esc((dev.name + " " + dev.host + " " + dev.group + " " + dev.role).lower())}">'
            f'<td><span class="badge {st_cls}">{st_label}</span></td>'
            f'<td><div class="dev-name">{esc(dev.name)}</div><div class="sub">{esc(dev.group)} · {esc(dev.role)}</div></td>'
            f'<td class="mono">{esc(dev.host)}</td>'
            f"<td>{ping_cell}</td>"
            f"<td>{svc_cell}</td>"
            f"</tr>"
        )

    avg_ping_display = f"{summary.avg_ping_ms:.1f} ms" if summary.avg_ping_ms is not None else "—"
    svc_pass_rate = (
        f"{(summary.services_ok / summary.total_services * 100.0):.1f}%"
        if summary.total_services > 0
        else "—"
    )

    diag_banner_html = ""
    if summary.local_network or summary.diagnosis:
        ln = summary.local_network or {}
        ns = ln.get("network_state", "unknown")
        banner_cls = "diag-ok" if ns == "ok" and summary.devices_down == 0 else ("diag-down" if ns == "offline" or summary.devices_down > 0 else "diag-warn")
        ips_txt = esc(", ".join(ln.get("local_ips") or []) or "無有效 IP")
        gw_txt = esc(ln.get("default_gateway") or "未偵測")
        dns_txt = esc(", ".join(ln.get("dns_servers") or []) or "未偵測")
        host_txt = esc(ln.get("hostname") or "localhost")
        summary_txt = esc(ln.get("summary") or "")
        hints_li = "".join(f"<li>{esc(h)}</li>" for h in (summary.diagnosis or []))
        diag_banner_html = f"""
  <section class="diag-box {banner_cls}">
    <div class="diag-hdr">
      <strong>本機網路自我診斷與異常研判</strong>
      <span class="mono">主機：{host_txt} · IP：{ips_txt} · 閘道：{gw_txt} · DNS：{dns_txt}</span>
    </div>
    {f'<div class="diag-sub">{summary_txt}</div>' if summary_txt else ''}
    {f'<ul class="diag-list">{hints_li}</ul>' if hints_li else ''}
  </section>"""

    return f"""<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>多設備 Ping 與服務健康巡檢報告 ({esc(summary.finished_at)})</title>
<style>
  :root {{
    --bg: #0f172a; --surface: #1e293b; --surface-2: #0b1220; --border: #334155;
    --text: #f1f5f9; --muted: #94a3b8;
    --ok: #22c55e; --ok-bg: rgba(34,197,94,.14);
    --warn: #f59e0b; --warn-bg: rgba(245,158,11,.15);
    --down: #ef4444; --down-bg: rgba(239,68,68,.16);
    --accent: #38bdf8;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Noto Sans TC", sans-serif; background: var(--bg); color: var(--text); padding: 24px; line-height: 1.5; }}
  .wrap {{ max-width: 1360px; margin: 0 auto; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-end; gap: 16px; margin-bottom: 20px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }}
  h1 {{ margin: 0; font-size: 22px; letter-spacing: -0.01em; }}
  .meta {{ color: var(--muted); font-size: 13px; margin-top: 4px; }}
  .diag-box {{ border-radius: 12px; padding: 14px 16px; margin-bottom: 18px; border: 1px solid var(--border); background: var(--surface); }}
  .diag-ok {{ border-color: rgba(34,197,94,.45); background: rgba(34,197,94,.08); }}
  .diag-warn {{ border-color: rgba(245,158,11,.5); background: rgba(245,158,11,.1); }}
  .diag-down {{ border-color: rgba(239,68,68,.55); background: rgba(239,68,68,.12); }}
  .diag-hdr {{ display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px; font-size: 13.5px; margin-bottom: 6px; }}
  .diag-sub {{ font-size: 13px; color: #e2e8f0; margin-bottom: 4px; }}
  .diag-list {{ margin: 6px 0 0; padding-left: 18px; font-size: 13px; color: #e2e8f0; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .kpi {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; }}
  .kpi-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }}
  .kpi-val {{ font-size: 26px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }}
  .c-ok {{ color: var(--ok); }} .c-warn {{ color: var(--warn); }} .c-down {{ color: var(--down); }} .c-accent {{ color: var(--accent); }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; align-items: center; }}
  input[type="search"] {{ background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 8px 12px; border-radius: 8px; min-width: 260px; font-size: 13px; }}
  .fbtn {{ background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 7px 12px; border-radius: 8px; cursor: pointer; font-size: 13px; }}
  .fbtn.active {{ border-color: var(--accent); background: rgba(56,189,248,.16); color: #e0f2fe; }}
  .table-card {{ background: var(--surface); border: 1px solid var(--border); border-radius: 12px; overflow: hidden; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
  th {{ text-align: left; background: var(--surface-2); color: var(--muted); font-weight: 600; font-size: 12px; padding: 12px 14px; border-bottom: 1px solid var(--border); }}
  td {{ padding: 12px 14px; border-bottom: 1px solid rgba(51,65,85,.6); vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  .dev-name {{ font-weight: 600; }}
  .sub {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }}
  .muted {{ color: var(--muted); }}
  .badge {{ display: inline-block; padding: 4px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 700; white-space: nowrap; }}
  .st-ok {{ background: var(--ok-bg); color: var(--ok); }}
  .st-warn {{ background: var(--warn-bg); color: var(--warn); }}
  .st-down {{ background: var(--down-bg); color: var(--down); }}
  .ping-down {{ color: var(--down); font-weight: 700; }}
  .svc-row {{ display: flex; align-items: baseline; gap: 8px; margin-bottom: 5px; flex-wrap: wrap; }}
  .svc-row:last-child {{ margin-bottom: 0; }}
  .pill {{ font-size: 11.5px; font-weight: 600; padding: 2px 8px; border-radius: 6px; white-space: nowrap; }}
  .pill-ok {{ background: var(--ok-bg); color: #86efac; }}
  .pill-warn {{ background: var(--warn-bg); color: #fde68a; }}
  .pill-down, .pill-error {{ background: var(--down-bg); color: #fca5a5; }}
  .pill-skipped {{ background: rgba(148,163,184,.15); color: var(--muted); }}
  .svc-msg {{ font-size: 12.5px; color: #cbd5e1; flex: 1; min-width: 180px; }}
  .svc-lat {{ color: var(--muted); font-size: 11.5px; }}
  @media print {{
    body {{ background: #fff; color: #0f172a; padding: 12px; }}
    .controls {{ display: none; }}
    .kpi, .table-card, .diag-box {{ border-color: #cbd5e1; background: #fff; }}
    th {{ background: #f1f5f9; color: #334155; }}
    .svc-msg, .diag-sub, .diag-list {{ color: #334155; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>多設備 Ping 與企業服務健康巡檢報告</h1>
      <div class="meta">掃描時間：{esc(summary.finished_at)} · 模式：{esc(summary.mode.upper())} · 總耗時：{summary.duration_ms:.0f} ms · 編號：{esc(summary.scan_id)}</div>
    </div>
    <button class="fbtn" onclick="window.print()">列印 / 另存 PDF</button>
  </header>
  {diag_banner_html}

  <section class="kpis">
    <div class="kpi"><div class="kpi-label">納管設備總數</div><div class="kpi-val">{summary.total_devices}</div></div>
    <div class="kpi"><div class="kpi-label">設備正常 (OK)</div><div class="kpi-val c-ok">{summary.devices_ok}</div></div>
    <div class="kpi"><div class="kpi-label">設備預警 (WARN)</div><div class="kpi-val c-warn">{summary.devices_warn}</div></div>
    <div class="kpi"><div class="kpi-label">設備異常 (DOWN)</div><div class="kpi-val c-down">{summary.devices_down}</div></div>
    <div class="kpi"><div class="kpi-label">服務通過率</div><div class="kpi-val c-accent">{svc_pass_rate}</div><div class="sub">{summary.services_ok}/{summary.total_services} 項服務正常</div></div>
    <div class="kpi"><div class="kpi-label">平均 Ping 延遲</div><div class="kpi-val">{avg_ping_display}</div></div>
  </section>

  <div class="controls">
    <input id="q" type="search" placeholder="篩選設備名稱、IP、群組或角色..." oninput="applyFilter()" />
    <button class="fbtn active" data-st="all" onclick="setSt('all', this)">全部 ({summary.total_devices})</button>
    <button class="fbtn" data-st="down" onclick="setSt('down', this)">僅異常 ({summary.devices_down})</button>
    <button class="fbtn" data-st="warn" onclick="setSt('warn', this)">僅預警 ({summary.devices_warn})</button>
    <button class="fbtn" data-st="ok" onclick="setSt('ok', this)">僅正常 ({summary.devices_ok})</button>
  </div>

  <div class="table-card">
    <table>
      <thead>
        <tr>
          <th style="width:110px;">狀態</th>
          <th style="width:220px;">設備與群組</th>
          <th style="width:140px;">主機 / IP</th>
          <th style="width:210px;">ICMP Ping</th>
          <th>服務健康明細 (AD / DHCP / DNS / Web / DB / TCP)</th>
        </tr>
      </thead>
      <tbody id="tbody">
        {"".join(rows_html)}
      </tbody>
    </table>
  </div>
</div>
<script>
  let curSt = 'all';
  function setSt(st, btn) {{
    curSt = st;
    document.querySelectorAll('.controls .fbtn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    applyFilter();
  }}
  function applyFilter() {{
    const q = (document.getElementById('q').value || '').trim().toLowerCase();
    document.querySelectorAll('#tbody tr').forEach(tr => {{
      const stOk = curSt === 'all' || tr.dataset.status === curSt;
      const qOk = !q || (tr.dataset.search || '').includes(q);
      tr.style.display = (stOk && qOk) ? '' : 'none';
    }});
  }}
</script>
</body>
</html>
"""


def export_html(summary: ScanSummary, path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render_html_report(summary), encoding="utf-8")
    return p
