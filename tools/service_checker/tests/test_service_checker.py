"""Automated unit & loopback integration tests for standalone service_checker."""

from __future__ import annotations

import asyncio
import http.server
import json
import socket
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen

# Ensure tools/service_checker is importable
TOOL_DIR = Path(__file__).resolve().parents[1]
if str(TOOL_DIR) not in sys.path:
    sys.path.insert(0, str(TOOL_DIR))

from checker.engine import build_demo_targets, compute_device_status, scan_all_devices
from checker.models import (
    DeviceTarget,
    PingResult,
    ServiceCheckConfig,
    ServiceCheckResult,
    load_targets_from_file,
    parse_service_shorthand,
    save_targets_to_file,
)
from checker.probes import (
    compute_jitter,
    parse_ping_output,
    probe_ad,
    probe_db,
    probe_dhcp,
    probe_dns,
    probe_ping,
    probe_tcp,
    probe_web,
)
from checker.reporters import (
    export_csv,
    export_html,
    export_json,
    format_terminal_report,
)
from checker.web_server import CheckerAppState, create_server


# ---------------------------------------------------------------------------
# Lightweight Local Mock Servers for Real Wire-Protocol Probe Testing
# ---------------------------------------------------------------------------

def _start_tcp_mock(handler_fn) -> tuple[socket.socket, int, threading.Thread]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]

    def _serve():
        srv.settimeout(3.0)
        try:
            conn, _ = srv.accept()
            with conn:
                conn.settimeout(2.0)
                handler_fn(conn)
        except Exception:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return srv, port, t


def _start_udp_dns_mock() -> tuple[socket.socket, int, threading.Thread]:
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def _serve():
        srv.settimeout(3.0)
        try:
            data, addr = srv.recvfrom(1024)
            txid = data[:2]
            # Standard response: QR=1, RD=1, RA=1, RCODE=0, QDCOUNT=1, ANCOUNT=1
            header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
            question = data[12:]
            # Answer: pointer to offset 12 (0xc00c), TYPE A (1), CLASS IN (1), TTL 60, RDLEN 4, IP 10.20.30.40
            answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton("10.20.30.40")
            srv.sendto(header + question + answer, addr)
        except Exception:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return srv, port, t


class ServiceCheckerTests(unittest.TestCase):
    def test_ping_output_parsers_multilingual(self) -> None:
        linux_out = """
PING 10.0.0.1 (10.0.0.1) 56(84) bytes of data.
64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=1.20 ms
64 bytes from 10.0.0.1: icmp_seq=2 ttl=64 time=2.40 ms
64 bytes from 10.0.0.1: icmp_seq=3 ttl=64 time=1.80 ms
64 bytes from 10.0.0.1: icmp_seq=4 ttl=64 time=2.00 ms
--- 10.0.0.1 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3005ms
"""
        sent, recv, rtts = parse_ping_output(linux_out, 4)
        self.assertEqual((sent, recv), (4, 4))
        self.assertEqual(rtts, [1.2, 2.4, 1.8, 2.0])
        self.assertAlmostEqual(compute_jitter(rtts), 0.67, places=2)

        win_zhtw = """
正在 Ping 10.10.1.10 (使用 32 位元組的資料):
回覆自 10.10.1.10: 位元組=32 時間<1ms TTL=128
回覆自 10.10.1.10: 位元組=32 時間=2ms TTL=128
回覆自 10.10.1.10: 位元組=32 時間=1ms TTL=128
要求等候逾時。
10.10.1.10 的 Ping 統計資料:
    封包: 已傳送 = 4，已收到 = 3, 已遺失 = 1 (25% 遺失)，
"""
        sent, recv, rtts = parse_ping_output(win_zhtw, 4)
        self.assertEqual((sent, recv), (4, 3))
        self.assertEqual(rtts, [0.5, 2.0, 1.0])

        win_en = """
Reply from 10.0.0.1: bytes=32 time<1ms TTL=64
Reply from 10.0.0.1: bytes=32 time=3ms TTL=64
Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),
"""
        sent, recv, rtts = parse_ping_output(win_en, 2)
        self.assertEqual((sent, recv), (2, 2))
        self.assertEqual(rtts, [0.5, 3.0])

    def test_real_loopback_ping(self) -> None:
        res = asyncio.run(probe_ping("127.0.0.1", count=2, timeout=2.0))
        self.assertEqual(res.status, "ok")
        self.assertEqual(res.received, 2)
        self.assertEqual(res.packet_loss_pct, 0.0)
        self.assertIsNotNone(res.avg_ms)

    def test_tcp_probe_and_banner(self) -> None:
        _, port, _ = _start_tcp_mock(lambda c: c.sendall(b"SSH-2.0-OpenSSH_9.6\r\n"))
        cfg = ServiceCheckConfig(type="tcp", name="SSH", port=port, params={"grab_banner": True})
        res = asyncio.run(probe_tcp("127.0.0.1", cfg, 2.0))
        self.assertEqual(res.status, "ok")
        self.assertIn("SSH-2.0-OpenSSH_9.6", res.message)

    def test_dns_udp_probe(self) -> None:
        _, port, _ = _start_udp_dns_mock()
        cfg = ServiceCheckConfig(
            type="dns",
            name="Local DNS",
            port=port,
            params={"query": "corp.local", "record_type": "A", "expected_answer": "10.20.30.40"},
        )
        res = asyncio.run(probe_dns("127.0.0.1", cfg, 2.0))
        self.assertEqual(res.status, "ok")
        self.assertIn("10.20.30.40", res.message)
        self.assertEqual(res.details["answers"], ["10.20.30.40"])

    def test_ad_ldap_rootdse_probe(self) -> None:
        def _ldap_mock(conn: socket.socket) -> None:
            req = conn.recv(512)
            if req and req[0] == 0x30:
                # Minimal BER SEQUENCE response containing DC=corp,DC=local
                body = b"\x02\x01\x01\x64\x13defaultNamingContextDC=corp,DC=local"
                conn.sendall(bytes([0x30, len(body)]) + body)

        _, ldap_port, _ = _start_tcp_mock(_ldap_mock)
        # Test AD probe with custom port list pointing to our mock LDAP port
        # Since _check_ldap_rootdse runs for 389/3268, also test standard TCP AD subport
        cfg = ServiceCheckConfig(type="ad", name="AD Mock", params={"ports": [ldap_port]})
        res = asyncio.run(probe_ad("127.0.0.1", cfg, 2.0))
        self.assertEqual(res.status, "ok")

    def test_dhcp_udp_probe_closed_port(self) -> None:
        # Pick an unbound local UDP port -> OS returns ICMP Port Unreachable -> down
        tmp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        tmp.bind(("127.0.0.1", 0))
        unused_port = tmp.getsockname()[1]
        tmp.close()

        cfg = ServiceCheckConfig(type="dhcp", name="DHCP Closed", port=unused_port, params={"mode": "udp_probe"})
        res = asyncio.run(probe_dhcp("127.0.0.1", cfg, 1.0))
        self.assertIn(res.status, ("down", "ok"))  # Linux loopback returns ICMP unreachable -> down

    def test_web_http_probe_with_keyword(self) -> None:
        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                body = b'{"status":"OK","service":"portal"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        httpd = http.server.HTTPServer(("127.0.0.1", 0), _H)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.handle_request, daemon=True)
        t.start()

        cfg = ServiceCheckConfig(
            type="web",
            name="Local Web",
            port=port,
            params={"scheme": "http", "path": "/health", "keyword": "portal", "expected_status": [200]},
        )
        res = asyncio.run(probe_web("127.0.0.1", cfg, 2.0))
        httpd.server_close()
        self.assertEqual(res.status, "ok")
        self.assertEqual(res.details["status_code"], 200)
        self.assertTrue(res.details["keyword_matched"])

    def test_db_handshakes_pg_mysql_mssql_redis(self) -> None:
        # PostgreSQL SSLRequest -> 'S'
        def _pg(c: socket.socket):
            data = c.recv(16)
            if len(data) == 8:
                c.sendall(b"S")

        _, pg_port, _ = _start_tcp_mock(_pg)
        pg_res = asyncio.run(probe_db("127.0.0.1", ServiceCheckConfig(type="db", port=pg_port, params={"engine": "postgresql"}), 2.0))
        self.assertEqual(pg_res.status, "ok")
        self.assertTrue(pg_res.details["ssl_supported"])

        # MySQL Greeting -> v8.0.39
        def _mysql(c: socket.socket):
            payload = b"\x0a8.0.39-MySQL\x00" + b"\x00" * 20
            hdr = bytes([len(payload), 0, 0, 0])
            c.sendall(hdr + payload)

        _, my_port, _ = _start_tcp_mock(_mysql)
        my_res = asyncio.run(probe_db("127.0.0.1", ServiceCheckConfig(type="db", port=my_port, params={"engine": "mysql"}), 2.0))
        self.assertEqual(my_res.status, "ok")
        self.assertIn("8.0.39-MySQL", my_res.message)

        # MSSQL TDS PRELOGIN -> v16.0.4135
        def _mssql(c: socket.socket):
            _ = c.recv(256)
            # Option 0 VERSION at offset 6 len 6 + terminator 0xFF + version bytes (16, 0, 4135, 0)
            body = struct.pack("!BHHB", 0x00, 6, 6, 0xFF) + struct.pack("!BBHH", 16, 0, 4135, 0)
            hdr = struct.pack("!BBHHBB", 0x04, 0x01, 8 + len(body), 0, 1, 0)
            c.sendall(hdr + body)

        _, ms_port, _ = _start_tcp_mock(_mssql)
        ms_res = asyncio.run(probe_db("127.0.0.1", ServiceCheckConfig(type="db", port=ms_port, params={"engine": "mssql"}), 2.0))
        self.assertEqual(ms_res.status, "ok")
        self.assertIn("16.0.4135", ms_res.message)

        # Redis PING -> +PONG
        def _redis(c: socket.socket):
            req = c.recv(64)
            if b"PING" in req:
                c.sendall(b"+PONG\r\n")

        _, rd_port, _ = _start_tcp_mock(_redis)
        rd_res = asyncio.run(probe_db("127.0.0.1", ServiceCheckConfig(type="db", port=rd_port, params={"engine": "redis"}), 2.0))
        self.assertEqual(rd_res.status, "ok")
        self.assertIn("+PONG", rd_res.message)

    def test_config_loaders_and_exporters(self) -> None:
        json_targets = load_targets_from_file(TOOL_DIR / "targets.example.json")
        self.assertGreaterEqual(len(json_targets), 5)

        csv_targets = load_targets_from_file(TOOL_DIR / "targets.example.csv")
        self.assertGreaterEqual(len(csv_targets), 5)

        shorthand = parse_service_shorthand("ad;dns:corp.local:A;dhcp:135,445;web:https://10.0.0.1;db:postgresql:5432;tcp:22,3389")
        self.assertEqual([s.type for s in shorthand], ["ad", "dns", "dhcp", "web", "db", "tcp", "tcp"])

        summary = asyncio.run(scan_all_devices(build_demo_targets(), demo=True))
        self.assertEqual(summary.total_devices, 10)
        self.assertGreater(summary.devices_ok, 0)
        self.assertGreater(summary.devices_down, 0)

        term = format_terminal_report(summary, use_color=False)
        self.assertIn("AD-DC01", term)

        with tempfile.TemporaryDirectory() as td:
            p_html = export_html(summary, Path(td) / "r.html")
            p_csv = export_csv(summary, Path(td) / "r.csv")
            p_json = export_json(summary, Path(td) / "r.json")
            self.assertIn("AD-DC01", p_html.read_text(encoding="utf-8"))
            self.assertIn("AD-DC01", p_csv.read_text(encoding="utf-8-sig"))
            parsed = json.loads(p_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["total_devices"], 10)

            save_path = Path(td) / "saved.json"
            save_targets_to_file(save_path, json_targets)
            reloaded = load_targets_from_file(save_path)
            self.assertEqual(len(reloaded), len(json_targets))

    def test_web_server_api_endpoints(self) -> None:
        state = CheckerAppState(targets=build_demo_targets(), demo=True)
        state.run_full_scan()
        server = create_server(state, host="127.0.0.1", port=0)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            # GET /
            with urlopen(f"http://127.0.0.1:{port}/") as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("多設備 Ping 與企業服務健康巡檢", resp.read().decode("utf-8"))

            # GET /api/state
            with urlopen(f"http://127.0.0.1:{port}/api/state") as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["mode"], "demo")
                self.assertEqual(len(data["targets"]), 10)
                self.assertEqual(data["latest"]["total_devices"], 10)

            # POST /api/quick-check (live check against 127.0.0.1)
            req = Request(
                f"http://127.0.0.1:{port}/api/quick-check",
                data=json.dumps({"host": "127.0.0.1", "services": ""}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req) as resp:
                qdata = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(qdata["host"], "127.0.0.1")
                self.assertEqual(qdata["ping"]["status"], "ok")

            # Export endpoints
            for ext in ("html", "csv", "json"):
                with urlopen(f"http://127.0.0.1:{port}/api/export/{ext}") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertGreater(len(resp.read()), 100)

            # POST /api/save-local
            with tempfile.TemporaryDirectory() as td:
                state.reports_dir = Path(td)
                req_save = Request(f"http://127.0.0.1:{port}/api/save-local", data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
                with urlopen(req_save) as resp:
                    saved = json.loads(resp.read().decode("utf-8"))
                    self.assertTrue(Path(saved["html"]).exists())
                    self.assertTrue(Path(saved["csv"]).exists())
                    self.assertTrue(Path(saved["json"]).exists())
        finally:
            server.shutdown()
            server.server_close()

    def test_local_diag_and_outage_root_cause_and_history(self) -> None:
        from checker.engine import append_scan_history, load_scan_history
        from checker.local_diag import LocalNetworkDiag, analyze_outage_root_cause
        from checker.models import DeviceCheckReport

        offline_diag = LocalNetworkDiag(
            hostname="workstation-01",
            platform="win32",
            local_ips=[],
            default_gateway=None,
            network_state="offline",
            summary="本機未偵測到有效區域網路 IP 與預設閘道",
        )
        hints_offline = analyze_outage_root_cause(offline_diag, [])
        self.assertTrue(any("疑似本機網路中斷" in h for h in hints_offline))

        ok_diag = LocalNetworkDiag(
            hostname="workstation-01",
            platform="win32",
            local_ips=["10.10.1.105"],
            default_gateway="10.10.1.254",
            network_state="ok",
            summary="本機正常",
        )
        # Simulate Ping OK but DB service down
        rep = DeviceCheckReport(
            id="db-1",
            name="DB-01",
            host="10.10.3.50",
            group="DB",
            role="database",
            status="down",
            ping=PingResult(enabled=True, status="ok", sent=4, received=4, avg_ms=1.5),
            services=[ServiceCheckResult(name="PostgreSQL", type="db", status="down", message="連線被拒絕")],
            checked_at="2026-12-16T13:00:00+08:00",
            duration_ms=10.0,
        )
        hints_svc = analyze_outage_root_cause(ok_diag, [rep])
        self.assertTrue(any("服務層異常" in h for h in hints_svc))

        # Test local JSONL history persistence
        summary = asyncio.run(scan_all_devices(build_demo_targets(), demo=True))
        self.assertIsNotNone(summary.local_network)
        self.assertGreater(len(summary.diagnosis), 0)
        with tempfile.TemporaryDirectory() as td:
            hfile = Path(td) / "scan_history.jsonl"
            append_scan_history(hfile, summary)
            loaded = load_scan_history(hfile)
            self.assertEqual(len(loaded), 1)
            self.assertEqual(loaded[0]["scan_id"], summary.scan_id)

    def test_device_status_icmp_blocked_fallback(self) -> None:
        ping_down = PingResult(enabled=True, status="down", sent=4, received=0, packet_loss_pct=100.0)
        svc_ok = [ServiceCheckResult(name="Web", type="web", status="ok", latency_ms=10.0)]
        self.assertEqual(compute_device_status(ping_down, svc_ok), "warn")
        self.assertEqual(compute_device_status(ping_down, []), "down")


if __name__ == "__main__":
    unittest.main()
