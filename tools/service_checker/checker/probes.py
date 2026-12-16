"""Pure-stdlib asynchronous probes for ICMP Ping, TCP, AD, DNS, DHCP, Web, and DB."""

from __future__ import annotations

import asyncio
import datetime as dt
import http.client
import os
import random
import re
import socket
import ssl
import struct
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .models import (
    DB_ENGINE_DEFAULT_PORTS,
    PingResult,
    ServiceCheckConfig,
    ServiceCheckResult,
)


# ============================================================================
# 1. Cross-platform ICMP Ping Probe (Windows en-US/zh-TW/zh-CN, Linux, macOS)
# ============================================================================

_RTT_PATTERN = re.compile(
    r"(?:time|時間|时间)\s*([=<])\s*([0-9]+(?:\.[0-9]+)?)\s*(?:ms|毫秒)?",
    re.IGNORECASE,
)
_LINUX_LOSS_PATTERN = re.compile(
    r"(\d+)\s+packets\s+transmitted,\s+(\d+)\s+(?:packets\s+)?received",
    re.IGNORECASE,
)
_WIN_EN_LOSS_PATTERN = re.compile(
    r"Sent\s*=\s*(\d+),\s*Received\s*=\s*(\d+)",
    re.IGNORECASE,
)
_WIN_ZH_LOSS_PATTERN = re.compile(
    r"(?:已傳送|已发送)\s*=\s*(\d+)[,，]\s*(?:已收到|已接收)\s*=\s*(\d+)",
    re.IGNORECASE,
)


def parse_ping_output(stdout: str, requested_count: int) -> Tuple[int, int, List[float]]:
    """Parse OS ping output across Linux, macOS, and Windows (English & Chinese)."""
    rtts: List[float] = []
    for op, val in _RTT_PATTERN.findall(stdout):
        num = float(val)
        if op == "<" and num <= 1.0:
            rtts.append(0.5)
        else:
            rtts.append(round(num, 2))

    sent = requested_count
    received = len(rtts)

    for pattern in (_LINUX_LOSS_PATTERN, _WIN_EN_LOSS_PATTERN, _WIN_ZH_LOSS_PATTERN):
        m = pattern.search(stdout)
        if m:
            sent = int(m.group(1))
            received = int(m.group(2))
            break

    # Guard against inconsistent summary vs parsed RTTs
    if received == 0 and rtts:
        received = len(rtts)
    if sent <= 0:
        sent = max(requested_count, received, 1)

    return sent, min(received, sent), rtts


def compute_jitter(rtts: List[float]) -> Optional[float]:
    """Compute mean consecutive absolute RTT difference (RFC 3550-style jitter)."""
    if not rtts:
        return None
    if len(rtts) == 1:
        return 0.0
    diffs = [abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts))]
    return round(sum(diffs) / len(diffs), 2)


async def probe_ping(
    host: str,
    count: int = 4,
    timeout: float = 2.0,
    warn_ms: float = 100.0,
    loss_warn_pct: float = 1.0,
) -> PingResult:
    """Execute native OS ICMP ping asynchronously and return latency/loss/jitter metrics."""
    count = max(1, min(int(count), 20))
    timeout = max(0.5, float(timeout))

    if sys.platform.startswith("win"):
        cmd = ["ping", "-n", str(count), "-w", str(int(timeout * 1000)), host]
        fallback_cmd = None
    elif sys.platform == "darwin":
        cmd = ["ping", "-c", str(count), "-W", str(int(timeout * 1000)), host]
        fallback_cmd = None
    else:
        cmd = ["ping", "-c", str(count), "-W", str(max(1, int(round(timeout)))), "-i", "0.2", host]
        fallback_cmd = ["ping", "-c", str(count), "-W", str(max(1, int(round(timeout)))), host]

    overall_timeout = max(timeout * count + 4.0, 6.0)

    async def _run(args: List[str]) -> Tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=overall_timeout)
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.communicate()
            raise
        encoding = "mbcs" if sys.platform.startswith("win") else "utf-8"
        return (
            proc.returncode or 0,
            out_b.decode(encoding, errors="replace"),
            err_b.decode(encoding, errors="replace"),
        )

    try:
        rc, stdout, stderr = await _run(cmd)
        if rc != 0 and fallback_cmd and ("cannot flood" in stderr.lower() or "minimal interval" in stderr.lower() or "operation not permitted" in stderr.lower()):
            rc, stdout, stderr = await _run(fallback_cmd)
    except FileNotFoundError:
        return PingResult(
            enabled=True,
            status="error",
            sent=count,
            received=0,
            packet_loss_pct=100.0,
            message="系統找不到 ping 指令",
        )
    except asyncio.TimeoutError:
        return PingResult(
            enabled=True,
            status="down",
            sent=count,
            received=0,
            packet_loss_pct=100.0,
            message=f"Ping 逾時（>{overall_timeout:.1f}s）",
        )
    except Exception as exc:
        return PingResult(
            enabled=True,
            status="error",
            sent=count,
            received=0,
            packet_loss_pct=100.0,
            message=f"Ping 執行錯誤：{exc}",
        )

    sent, received, rtts = parse_ping_output(stdout + "\n" + stderr, count)
    loss_pct = round(((sent - received) / sent) * 100.0, 1) if sent > 0 else 100.0

    if received == 0:
        err_hint = stderr.strip().splitlines()[0] if stderr.strip() else "無回應（100% 封包遺失）"
        return PingResult(
            enabled=True,
            status="down",
            sent=sent,
            received=0,
            packet_loss_pct=100.0,
            message=err_hint,
        )

    min_ms = round(min(rtts), 2) if rtts else None
    max_ms = round(max(rtts), 2) if rtts else None
    avg_ms = round(sum(rtts) / len(rtts), 2) if rtts else None
    jitter_ms = compute_jitter(rtts)

    reasons: List[str] = []
    status = "ok"
    if loss_pct >= loss_warn_pct:
        status = "warn"
        reasons.append(f"封包遺失 {loss_pct}%")
    if avg_ms is not None and avg_ms >= warn_ms:
        status = "warn"
        reasons.append(f"平均延遲偏高 ({avg_ms}ms >= {warn_ms}ms)")

    if not reasons:
        msg = f"正常 (avg {avg_ms}ms, jitter {jitter_ms}ms, loss {loss_pct}%)"
    else:
        msg = "；".join(reasons)

    return PingResult(
        enabled=True,
        status=status,
        sent=sent,
        received=received,
        packet_loss_pct=loss_pct,
        min_ms=min_ms,
        avg_ms=avg_ms,
        max_ms=max_ms,
        jitter_ms=jitter_ms,
        rtts_ms=rtts,
        message=msg,
    )


# ============================================================================
# Shared TLS Certificate Inspection Helper
# ============================================================================

def _parse_cert_dict(cert: Dict[str, Any]) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    if not cert:
        return info

    subject = {}
    for rdn in cert.get("subject", ()):
        for k, v in rdn:
            subject[k] = v
    issuer = {}
    for rdn in cert.get("issuer", ()):
        for k, v in rdn:
            issuer[k] = v

    if subject.get("commonName"):
        info["subject_cn"] = subject["commonName"]
    if issuer.get("commonName") or issuer.get("organizationName"):
        info["issuer"] = issuer.get("commonName") or issuer.get("organizationName")

    not_after = cert.get("notAfter")
    if not_after:
        info["not_after"] = not_after
        try:
            exp_dt = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=dt.timezone.utc
            )
            now = dt.datetime.now(dt.timezone.utc)
            info["days_remaining"] = int((exp_dt - now).total_seconds() // 86400)
            info["expires_iso"] = exp_dt.strftime("%Y-%m-%d")
        except ValueError:
            pass
    return info


def _decode_der_cert_fallback(der_bytes: bytes) -> Dict[str, Any]:
    """Decode peer DER certificate even when CERT_NONE was used (e.g. internal self-signed CA)."""
    if not der_bytes:
        return {}
    pem = ssl.DER_cert_to_PEM_cert(der_bytes)
    test_decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if callable(test_decode):
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as tf:
                tf.write(pem)
                tmp_path = tf.name
            cert_dict = test_decode(tmp_path)
            return _parse_cert_dict(cert_dict)
        except Exception:
            pass
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
    return {}


def inspect_tls_sync(
    host: str,
    port: int,
    timeout: float,
    server_hostname: Optional[str] = None,
    verify_ssl: bool = False,
) -> Dict[str, Any]:
    """Perform TLS handshake and extract protocol version and certificate metadata."""
    sni = server_hostname or host
    # First try strict verification to determine trust status
    trusted = False
    cert_info: Dict[str, Any] = {}
    tls_version = ""

    def _connect_with_ctx(ctx: ssl.SSLContext) -> Tuple[str, Dict[str, Any], bytes]:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with ctx.wrap_socket(raw_sock, server_hostname=sni) as ssock:
                ver = ssock.version() or ""
                parsed = _parse_cert_dict(ssock.getpeercert() or {})
                der = ssock.getpeercert(binary_form=True) or b""
                return ver, parsed, der

    try:
        ctx_strict = ssl.create_default_context()
        tls_version, cert_info, der = _connect_with_ctx(ctx_strict)
        trusted = True
        if not cert_info and der:
            cert_info = _decode_der_cert_fallback(der)
    except ssl.SSLCertVerificationError as exc:
        if verify_ssl:
            raise
        ctx_unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx_unverified.check_hostname = False
        ctx_unverified.verify_mode = ssl.CERT_NONE
        tls_version, cert_info, der = _connect_with_ctx(ctx_unverified)
        if not cert_info and der:
            cert_info = _decode_der_cert_fallback(der)
        cert_info["verify_note"] = str(exc.verify_message if hasattr(exc, "verify_message") else exc)

    cert_info["tls_version"] = tls_version
    cert_info["trusted_ca"] = trusted
    return cert_info


# ============================================================================
# 2. Custom TCP Port Probe (Single or Multi-Port + Optional Banner & TLS)
# ============================================================================

async def _single_tcp_check(
    host: str,
    port: int,
    timeout: float,
    grab_banner: bool = False,
) -> Tuple[bool, float, str]:
    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        latency = round((time.perf_counter() - t0) * 1000.0, 2)
        banner = ""
        if grab_banner:
            try:
                data = await asyncio.wait_for(reader.read(256), timeout=min(0.8, timeout))
                banner = data.decode("utf-8", errors="replace").strip().replace("\r", " ").replace("\n", " ")[:120]
            except Exception:
                banner = ""
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True, latency, banner
    except asyncio.TimeoutError:
        return False, round((time.perf_counter() - t0) * 1000.0, 2), "連線逾時"
    except socket.gaierror:
        return False, round((time.perf_counter() - t0) * 1000.0, 2), "DNS 名稱解析失敗（可能網路中斷或 DNS 異常）"
    except ConnectionRefusedError:
        return False, round((time.perf_counter() - t0) * 1000.0, 2), "連線被拒絕 (Port Closed)"
    except OSError as exc:
        return False, round((time.perf_counter() - t0) * 1000.0, 2), f"網路錯誤: {exc.strerror or exc}"


async def probe_tcp(host: str, cfg: ServiceCheckConfig, default_timeout: float) -> ServiceCheckResult:
    timeout = cfg.timeout or default_timeout
    grab_banner = bool(cfg.params.get("grab_banner", False))
    check_tls = bool(cfg.params.get("tls", False))
    ssl_warn_days = int(cfg.params.get("ssl_warn_days", 30))

    raw_ports = cfg.params.get("ports")
    if isinstance(raw_ports, list) and raw_ports:
        ports = [int(p) for p in raw_ports]
    else:
        ports = [int(cfg.port or 80)]

    if len(ports) == 1:
        p = ports[0]
        ok, latency, banner_or_err = await _single_tcp_check(host, p, timeout, grab_banner=grab_banner)
        if not ok:
            return ServiceCheckResult(
                name=cfg.resolved_name(),
                type="tcp",
                status="down",
                latency_ms=latency,
                port=p,
                message=f"TCP:{p} {banner_or_err}",
                details={"port": p, "open": False},
            )
        details: Dict[str, Any] = {"port": p, "open": True}
        status = "ok"
        msg = f"TCP:{p} 開啟 ({latency}ms)"
        if banner_or_err:
            details["banner"] = banner_or_err
            msg += f" | Banner: {banner_or_err[:60]}"
        if check_tls:
            try:
                tls_info = await asyncio.to_thread(
                    inspect_tls_sync,
                    host,
                    p,
                    timeout,
                    cfg.params.get("sni"),
                    bool(cfg.params.get("verify_ssl", False)),
                )
                details["tls"] = tls_info
                days = tls_info.get("days_remaining")
                if days is not None:
                    if days < 0:
                        status = "down"
                        msg += f" | SSL 憑證已過期 ({days}天)"
                    elif days <= ssl_warn_days:
                        status = "warn"
                        msg += f" | SSL 即將到期 ({days}天)"
                    else:
                        msg += f" | {tls_info.get('tls_version', 'TLS')} (剩餘 {days} 天)"
            except Exception as exc:
                status = "warn"
                msg += f" | TLS 檢查異常: {exc}"
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="tcp",
            status=status,
            latency_ms=latency,
            port=p,
            message=msg,
            details=details,
        )

    # Multi-port concurrent check
    t0 = time.perf_counter()
    results = await asyncio.gather(*[_single_tcp_check(host, p, timeout, grab_banner=grab_banner) for p in ports])
    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    port_map: Dict[str, Any] = {}
    up_ports: List[int] = []
    down_ports: List[int] = []
    for p, (ok, lat, info) in zip(ports, results):
        port_map[str(p)] = {"open": ok, "latency_ms": lat, "info": info}
        if ok:
            up_ports.append(p)
        else:
            down_ports.append(p)

    if not down_ports:
        status = "ok"
        msg = f"全部開啟 ({len(up_ports)}/{len(ports)}): {','.join(map(str, up_ports))}"
    elif up_ports:
        status = "warn"
        msg = f"部分異常：開啟 {','.join(map(str, up_ports))} / 失敗 {','.join(map(str, down_ports))}"
    else:
        status = "down"
        msg = f"全部無法連線：{','.join(map(str, down_ports))}"

    return ServiceCheckResult(
        name=cfg.resolved_name(),
        type="tcp",
        status=status,
        latency_ms=total_ms,
        port=ports[0],
        message=msg,
        details={"ports": port_map},
    )


# ============================================================================
# 3. Active Directory (AD) Probe: LDAP RootDSE + LDAPS + Kerberos + SMB + GC
# ============================================================================

# Minimal LDAPv3 RootDSE SearchRequest (MessageID=1, base="", scope=baseObject, filter=(objectClass=*))
_LDAP_ROOTDSE_SEARCH_REQ = bytes.fromhex(
    "3025"          # SEQUENCE (37 bytes)
    "020101"        # messageID = 1
    "6320"          # SearchRequest [APPLICATION 3] (32 bytes)
    "0400"          # baseObject = ""
    "0a0100"        # scope = baseObject (0)
    "0a0100"        # derefAliases = neverDerefAliases (0)
    "020101"        # sizeLimit = 1
    "020103"        # timeLimit = 3
    "010100"        # typesOnly = FALSE
    "870b"          # filter: present [7] (11 bytes)
    "6f626a656374436c617373"  # "objectClass"
    "3000"          # attributes = SEQUENCE {} (all operational/default attrs)
)

_AD_PORT_LABELS: Dict[int, str] = {
    88: "Kerberos",
    135: "RPC",
    389: "LDAP",
    445: "SMB/SYSVOL",
    636: "LDAPS",
    3268: "GC-LDAP",
    3269: "GC-LDAPS",
}


async def _check_ldap_rootdse(host: str, port: int, timeout: float) -> Tuple[bool, float, str, Dict[str, Any]]:
    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.write(_LDAP_ROOTDSE_SEARCH_REQ)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        resp = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        latency = round((time.perf_counter() - t0) * 1000.0, 2)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass

        if resp and resp[0] == 0x30:
            # Extract DC=... naming context if present in ASCII strings
            text = resp.decode("latin-1", errors="ignore")
            dc_matches = re.findall(r"(?:DC=[A-Za-z0-9-]+(?:,DC=[A-Za-z0-9-]+)+)", text, re.IGNORECASE)
            naming_ctx = dc_matches[0] if dc_matches else ""
            meta: Dict[str, Any] = {"ldap_protocol_ok": True, "bytes": len(resp)}
            if naming_ctx:
                meta["naming_context"] = naming_ctx
            note = f"LDAPv3 RootDSE 正常" + (f" ({naming_ctx})" if naming_ctx else "")
            return True, latency, note, meta
        return True, latency, "TCP 開啟（未收到標準 LDAP BER 回應）", {"ldap_protocol_ok": False}
    except asyncio.TimeoutError:
        return False, round((time.perf_counter() - t0) * 1000.0, 2), "連線逾時", {}
    except ConnectionRefusedError:
        return False, round((time.perf_counter() - t0) * 1000.0, 2), "連線被拒絕", {}
    except OSError as exc:
        return False, round((time.perf_counter() - t0) * 1000.0, 2), f"網路錯誤: {exc.strerror or exc}", {}


async def probe_ad(host: str, cfg: ServiceCheckConfig, default_timeout: float) -> ServiceCheckResult:
    timeout = cfg.timeout or default_timeout
    ports = cfg.params.get("ports") or [389, 636, 88, 445]
    ports = [int(p) for p in ports]
    ssl_warn_days = int(cfg.params.get("ssl_warn_days", 30))

    t0 = time.perf_counter()

    async def _check_subport(p: int) -> Tuple[int, Dict[str, Any]]:
        label = _AD_PORT_LABELS.get(p, f"Port-{p}")
        if p in (389, 3268):
            ok, lat, note, meta = await _check_ldap_rootdse(host, p, timeout)
            return p, {"label": label, "open": ok, "latency_ms": lat, "note": note, **meta}
        if p in (636, 3269):
            t_sub = time.perf_counter()
            try:
                tls_info = await asyncio.to_thread(
                    inspect_tls_sync,
                    host,
                    p,
                    timeout,
                    cfg.params.get("sni"),
                    bool(cfg.params.get("verify_ssl", False)),
                )
                lat = round((time.perf_counter() - t_sub) * 1000.0, 2)
                days = tls_info.get("days_remaining")
                note = f"{tls_info.get('tls_version', 'TLS')} 握手成功"
                if days is not None:
                    note += f" (憑證剩餘 {days} 天)"
                return p, {"label": label, "open": True, "latency_ms": lat, "note": note, "tls": tls_info}
            except Exception as exc:
                lat = round((time.perf_counter() - t_sub) * 1000.0, 2)
                return p, {"label": label, "open": False, "latency_ms": lat, "note": str(exc)}
        ok, lat, info = await _single_tcp_check(host, p, timeout)
        return p, {"label": label, "open": ok, "latency_ms": lat, "note": "開啟" if ok else info}

    sub_results = dict(await asyncio.gather(*[_check_subport(p) for p in ports]))
    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    ok_labels = [f"{sub_results[p]['label']}({p})" for p in ports if sub_results[p]["open"]]
    fail_labels = [f"{sub_results[p]['label']}({p})" for p in ports if not sub_results[p]["open"]]

    cert_warnings: List[str] = []
    for p in (636, 3269):
        if p in sub_results and sub_results[p].get("open"):
            days = (sub_results[p].get("tls") or {}).get("days_remaining")
            if days is not None and days < 0:
                cert_warnings.append(f"LDAPS({p}) 憑證已過期")
            elif days is not None and days <= ssl_warn_days:
                cert_warnings.append(f"LDAPS({p}) 憑證將於 {days} 天後到期")

    if not ok_labels:
        status = "down"
        msg = f"AD 服務無回應（失敗：{', '.join(fail_labels)}）"
    elif fail_labels:
        # If both LDAP(389) and Kerberos(88) are down, mark down; otherwise warn
        critical_down = (389 in sub_results and not sub_results[389]["open"]) and (
            88 in sub_results and not sub_results[88]["open"]
        )
        status = "down" if critical_down else "warn"
        msg = f"部分異常：正常 {', '.join(ok_labels)}；失敗 {', '.join(fail_labels)}"
    elif cert_warnings:
        status = "warn"
        msg = f"AD 服務埠正常，但 {'；'.join(cert_warnings)}"
    else:
        status = "ok"
        ctx = ""
        if 389 in sub_results and sub_results[389].get("naming_context"):
            ctx = f" | {sub_results[389]['naming_context']}"
        msg = f"AD 正常 ({len(ok_labels)}/{len(ports)} 埠通過: {', '.join(ok_labels)}){ctx}"

    return ServiceCheckResult(
        name=cfg.resolved_name(),
        type="ad",
        status=status,
        latency_ms=total_ms,
        port=389 if 389 in ports else ports[0],
        message=msg,
        details={"sub_ports": {str(k): v for k, v in sub_results.items()}},
    )


# ============================================================================
# 4. DNS Probe (Pure-Python RFC 1035 Wire-Format UDP/TCP Resolver)
# ============================================================================

_DNS_QTYPES: Dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
}

_DNS_RCODES: Dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def build_dns_query(domain: str, qtype: str = "A") -> Tuple[int, bytes]:
    txid = random.randint(0, 0xFFFF)
    flags = 0x0100  # Standard query, recursion desired (RD=1)
    header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii", errors="ignore")
        for label in domain.strip(".").split(".")
        if label
    ) + b"\x00"
    qtype_id = _DNS_QTYPES.get(qtype.upper(), 1)
    question = qname + struct.pack("!HH", qtype_id, 1)  # IN class
    return txid, header + question


def _decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    orig_offset = offset
    seen_offsets = set()

    while offset < len(packet):
        if offset in seen_offsets:
            break
        seen_offsets.add(offset)
        length = packet[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                orig_offset = offset + 2
                jumped = True
            offset = pointer
            continue
        offset += 1
        labels.append(packet[offset : offset + length].decode("ascii", errors="replace"))
        offset += length

    return ".".join(labels), (orig_offset if jumped else offset)


def parse_dns_response(packet: bytes, expected_txid: int) -> Dict[str, Any]:
    if len(packet) < 12:
        raise ValueError("DNS 回應封包長度不足")
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        raise ValueError(f"DNS Transaction ID 不符 ({txid} != {expected_txid})")
    rcode = flags & 0x000F
    rcode_name = _DNS_RCODES.get(rcode, f"RCODE_{rcode}")

    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_dns_name(packet, offset)
        offset += 4  # QTYPE + QCLASS

    answers: List[str] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        _, offset = _decode_dns_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata = packet[offset : offset + rdlength]
        if rtype == 1 and rdlength == 4:  # A
            answers.append(socket.inet_ntoa(rdata))
        elif rtype == 28 and rdlength == 16:  # AAAA
            answers.append(socket.inet_ntop(socket.AF_INET6, rdata))
        elif rtype in (2, 5, 12):  # NS, CNAME, PTR
            name, _ = _decode_dns_name(packet, offset)
            answers.append(name)
        elif rtype == 15 and rdlength > 2:  # MX
            pref = struct.unpack("!H", rdata[:2])[0]
            exch, _ = _decode_dns_name(packet, offset + 2)
            answers.append(f"{pref} {exch}")
        elif rtype == 16 and rdlength >= 1:  # TXT
            txt_len = rdata[0]
            answers.append(rdata[1 : 1 + txt_len].decode("utf-8", errors="replace"))
        elif rtype == 33 and rdlength > 6:  # SRV
            prio, weight, srv_port = struct.unpack("!HHH", rdata[:6])
            target, _ = _decode_dns_name(packet, offset + 6)
            answers.append(f"{target}:{srv_port} (p={prio},w={weight})")
        else:
            answers.append(f"TYPE{rtype}({rdlength}B)")
        offset += rdlength

    return {
        "rcode": rcode,
        "rcode_name": rcode_name,
        "answer_count": ancount,
        "answers": answers,
    }


class _UDPClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future):
        self.future = future

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


async def probe_dns(host: str, cfg: ServiceCheckConfig, default_timeout: float) -> ServiceCheckResult:
    timeout = cfg.timeout or default_timeout
    port = int(cfg.port or 53)
    query_domain = str(cfg.params.get("query") or "example.com").strip()
    record_type = str(cfg.params.get("record_type") or "A").strip().upper()
    use_tcp = bool(cfg.params.get("use_tcp", False))
    expected_answer = str(cfg.params.get("expected_answer") or "").strip()

    txid, packet = build_dns_query(query_domain, record_type)
    t0 = time.perf_counter()

    try:
        if use_tcp:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
            writer.write(struct.pack("!H", len(packet)) + packet)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
            len_hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
            resp_len = struct.unpack("!H", len_hdr)[0]
            resp = await asyncio.wait_for(reader.readexactly(resp_len), timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        else:
            loop = asyncio.get_running_loop()
            fut: asyncio.Future = loop.create_future()
            transport, _ = await asyncio.wait_for(
                loop.create_datagram_endpoint(
                    lambda: _UDPClientProtocol(fut),
                    remote_addr=(host, port),
                ),
                timeout=timeout,
            )
            try:
                transport.sendto(packet)
                resp = await asyncio.wait_for(fut, timeout=timeout)
            finally:
                transport.close()

        latency = round((time.perf_counter() - t0) * 1000.0, 2)
        parsed = parse_dns_response(resp, txid)
        rcode_name = parsed["rcode_name"]
        answers = parsed["answers"]

        if rcode_name == "NOERROR":
            if expected_answer and expected_answer not in answers:
                status = "warn"
                msg = f"DNS 解析回應與預期不符（預期 {expected_answer}，實際 {', '.join(answers) or '無'}）"
            elif not answers:
                status = "warn"
                msg = f"DNS {rcode_name} 但無 {record_type} 紀錄 ({query_domain}, {latency}ms)"
            else:
                status = "ok"
                msg = f"{query_domain} [{record_type}] -> {', '.join(answers[:3])} ({latency}ms)"
        elif rcode_name == "NXDOMAIN":
            status = "warn"
            msg = f"DNS 伺服器可回應但查無網域 NXDOMAIN ({query_domain}, {latency}ms)"
        else:
            status = "down"
            msg = f"DNS 回應錯誤：{rcode_name} ({query_domain}, {latency}ms)"

        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="dns",
            status=status,
            latency_ms=latency,
            port=port,
            message=msg,
            details={
                "query": query_domain,
                "record_type": record_type,
                "transport": "TCP" if use_tcp else "UDP",
                **parsed,
            },
        )
    except asyncio.TimeoutError:
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="dns",
            status="down",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            port=port,
            message=f"DNS 查詢逾時 ({query_domain} @ {host}:{port})",
            details={"query": query_domain, "record_type": record_type},
        )
    except Exception as exc:
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="dns",
            status="down",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            port=port,
            message=f"DNS 查詢失敗：{exc}",
            details={"query": query_domain, "record_type": record_type},
        )


# ============================================================================
# 5. DHCP Probe (RFC 2131 Discover / Inform UDP Probe + Auxiliary Port Check)
# ============================================================================

def _build_dhcp_packet(msg_type: int, xid: int, client_mac: bytes) -> bytes:
    """Build RFC 2131 BOOTP/DHCP packet (msg_type: 1=DISCOVER, 8=INFORM)."""
    # op=1 (BOOTREQUEST), htype=1 (Ethernet), hlen=6, hops=0
    header = struct.pack("!BBBBIHH", 1, 1, 6, 0, xid, 0, 0x8000 if msg_type == 1 else 0x0000)
    addrs = b"\x00" * 16  # ciaddr, yiaddr, siaddr, giaddr
    chaddr = client_mac.ljust(16, b"\x00")
    sname_file = b"\x00" * 192
    magic_cookie = b"\x63\x82\x53\x63"
    options = bytes([53, 1, msg_type, 55, 4, 1, 3, 6, 15, 255])
    return header + addrs + chaddr + sname_file + magic_cookie + options


def _parse_dhcp_reply(data: bytes, expected_xid: int) -> Optional[Dict[str, Any]]:
    if len(data) < 240:
        return None
    op, _htype, _hlen, _hops, xid = struct.unpack("!BBBBI", data[:8])
    if op != 2 or xid != expected_xid:
        return None
    yiaddr = socket.inet_ntoa(data[16:20])
    siaddr = socket.inet_ntoa(data[20:24])
    server_id = siaddr
    dhcp_type = 0
    if data[236:240] == b"\x63\x82\x53\x63":
        idx = 240
        while idx < len(data):
            opt = data[idx]
            if opt == 255:
                break
            if opt == 0:
                idx += 1
                continue
            if idx + 1 >= len(data):
                break
            olen = data[idx + 1]
            oval = data[idx + 2 : idx + 2 + olen]
            if opt == 53 and olen >= 1:
                dhcp_type = oval[0]
            elif opt == 54 and olen == 4:
                server_id = socket.inet_ntoa(oval)
            idx += 2 + olen
    type_names = {2: "DHCPOFFER", 5: "DHCPACK", 6: "DHCPNAK"}
    return {
        "reply_type": type_names.get(dhcp_type, f"TYPE_{dhcp_type}"),
        "offered_ip": yiaddr,
        "server_id": server_id,
    }


def _dhcp_discover_sync(host: str, port: int, timeout: float) -> Dict[str, Any]:
    xid = random.randint(1, 0xFFFFFFFF)
    mac = bytes([0x02, random.randint(0, 255), random.randint(0, 255), random.randint(0, 255), random.randint(0, 255), random.randint(0, 255)])
    pkt = _build_dhcp_packet(1, xid, mac)  # DHCPDISCOVER

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(timeout)
    try:
        sock.bind(("0.0.0.0", 68))
        target_ip = host if host and host != "broadcast" else "255.255.255.255"
        sock.sendto(pkt, (target_ip, port))
        deadline = time.perf_counter() + timeout
        while time.perf_counter() < deadline:
            remaining = max(0.05, deadline - time.perf_counter())
            sock.settimeout(remaining)
            data, addr = sock.recvfrom(2048)
            parsed = _parse_dhcp_reply(data, xid)
            if parsed:
                parsed["responder_ip"] = addr[0]
                return {"ok": True, "mode": "discover", **parsed}
        return {"ok": False, "mode": "discover", "error": "未收到 DHCPOFFER 回應（逾時）"}
    except PermissionError:
        return {"ok": False, "mode": "discover", "permission_denied": True, "error": "綁定 UDP 68 需要系統管理員/root 權限"}
    except OSError as exc:
        return {"ok": False, "mode": "discover", "bind_error": True, "error": f"UDP 68 綁定失敗：{exc}"}
    finally:
        sock.close()


def _dhcp_udp_probe_sync(host: str, port: int, timeout: float) -> Dict[str, Any]:
    """Send RFC 2131 DHCPINFORM over connected UDP to detect ICMP Port Unreachable or live reply."""
    xid = random.randint(1, 0xFFFFFFFF)
    mac = bytes([0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x01])
    pkt = _build_dhcp_packet(8, xid, mac)  # DHCPINFORM

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(min(timeout, 1.5))
    try:
        sock.connect((host, port))
        sock.send(pkt)
        try:
            data = sock.recv(2048)
            parsed = _parse_dhcp_reply(data, xid)
            if parsed:
                return {"state": "reply", **parsed}
            return {"state": "reply", "bytes": len(data)}
        except ConnectionRefusedError:
            return {"state": "closed", "error": f"ICMP Port Unreachable（UDP:{port} 未開啟）"}
        except socket.timeout:
            # Standard for DHCP servers (replies go to UDP 68 or filtered across subnet)
            return {"state": "open_or_filtered"}
    except OSError as exc:
        return {"state": "error", "error": str(exc)}
    finally:
        sock.close()


async def probe_dhcp(host: str, cfg: ServiceCheckConfig, default_timeout: float) -> ServiceCheckResult:
    timeout = cfg.timeout or default_timeout
    port = int(cfg.port or 67)
    mode = str(cfg.params.get("mode") or "auto").lower()
    aux_ports = [int(p) for p in (cfg.params.get("aux_ports") or [])]

    t0 = time.perf_counter()

    if mode == "discover":
        res = await asyncio.to_thread(_dhcp_discover_sync, host, port, timeout)
        lat = round((time.perf_counter() - t0) * 1000.0, 2)
        if res.get("ok"):
            return ServiceCheckResult(
                name=cfg.resolved_name(),
                type="dhcp",
                status="ok",
                latency_ms=lat,
                port=port,
                message=f"收到 {res.get('reply_type')} (分配 IP: {res.get('offered_ip')}, Server: {res.get('server_id')}, {lat}ms)",
                details=res,
            )
        status = "warn" if (res.get("permission_denied") or res.get("bind_error")) else "down"
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="dhcp",
            status=status,
            latency_ms=lat,
            port=port,
            message=res.get("error", "DHCP Discover 失敗"),
            details=res,
        )

    if mode == "tcp" and aux_ports:
        sub_checks = await asyncio.gather(*[_single_tcp_check(host, p, timeout) for p in aux_ports])
        lat = round((time.perf_counter() - t0) * 1000.0, 2)
        ok_p = [p for p, (ok, _, _) in zip(aux_ports, sub_checks) if ok]
        fail_p = [p for p, (ok, _, _) in zip(aux_ports, sub_checks) if not ok]
        status = "ok" if not fail_p else ("warn" if ok_p else "down")
        msg = (
            f"DHCP 管理/輔助埠正常 ({','.join(map(str, ok_p))}, {lat}ms)"
            if not fail_p
            else f"DHCP 輔助埠異常（失敗：{','.join(map(str, fail_p))}）"
        )
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="dhcp",
            status=status,
            latency_ms=lat,
            port=aux_ports[0],
            message=msg,
            details={"mode": "tcp", "ok_ports": ok_p, "fail_ports": fail_p},
        )

    # Default 'auto' / 'udp_probe': UDP 67 probe + optional aux TCP ports
    udp_res = await asyncio.to_thread(_dhcp_udp_probe_sync, host, port, timeout)
    aux_details: Dict[str, Any] = {}
    aux_all_ok = True
    aux_any_ok = False
    if aux_ports:
        sub_checks = await asyncio.gather(*[_single_tcp_check(host, p, timeout) for p in aux_ports])
        for p, (ok, sub_lat, info) in zip(aux_ports, sub_checks):
            aux_details[str(p)] = {"open": ok, "latency_ms": sub_lat, "info": info}
            if ok:
                aux_any_ok = True
            else:
                aux_all_ok = False

    lat = round((time.perf_counter() - t0) * 1000.0, 2)
    state = udp_res.get("state")

    if state == "closed":
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="dhcp",
            status="down",
            latency_ms=lat,
            port=port,
            message=udp_res.get("error", f"UDP:{port} 未開啟"),
            details={"udp_probe": udp_res, "aux_ports": aux_details},
        )
    if state == "error":
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="dhcp",
            status="down",
            latency_ms=lat,
            port=port,
            message=f"DHCP UDP 探測失敗：{udp_res.get('error')}",
            details={"udp_probe": udp_res, "aux_ports": aux_details},
        )
    if state == "reply":
        status = "ok" if (not aux_ports or aux_all_ok) else "warn"
        msg = f"DHCP UDP:{port} 收到回應 ({udp_res.get('reply_type', 'OK')}, {lat}ms)"
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="dhcp",
            status=status,
            latency_ms=lat,
            port=port,
            message=msg,
            details={"udp_probe": udp_res, "aux_ports": aux_details},
        )

    # open_or_filtered
    if aux_ports:
        if aux_all_ok:
            status = "ok"
            msg = f"DHCP UDP:{port} 無拒絕回應且輔助埠 ({','.join(map(str, aux_ports))}) 正常"
        elif aux_any_ok:
            status = "warn"
            msg = f"DHCP UDP:{port} open|filtered，但部分輔助埠異常"
        else:
            status = "down"
            msg = f"DHCP 輔助管理埠 ({','.join(map(str, aux_ports))}) 全部無法連線"
    else:
        status = "ok"
        msg = f"DHCP UDP:{port} 探測通過（open|filtered；如需驗證租約請改用 mode=discover）"

    return ServiceCheckResult(
        name=cfg.resolved_name(),
        type="dhcp",
        status=status,
        latency_ms=lat,
        port=port,
        message=msg,
        details={"udp_probe": udp_res, "aux_ports": aux_details},
    )


# ============================================================================
# 6. Web (HTTP / HTTPS) Probe + SSL Certificate Expiry Inspection
# ============================================================================

def _probe_web_sync(host: str, cfg: ServiceCheckConfig, timeout: float) -> ServiceCheckResult:
    url = str(cfg.params.get("url") or "").strip()
    if url:
        parsed = urlparse(url)
        scheme = parsed.scheme.lower() or "http"
        target_host = parsed.hostname or host
        target_port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
    else:
        scheme = str(cfg.params.get("scheme") or ("https" if cfg.port == 443 else "http")).lower()
        target_host = host
        target_port = int(cfg.port or (443 if scheme == "https" else 80))
        path = str(cfg.params.get("path") or "/")
        url = f"{scheme}://{target_host}:{target_port}{path}"

    method = str(cfg.params.get("method") or "GET").upper()
    host_header = str(cfg.params.get("host_header") or target_host)
    verify_ssl = bool(cfg.params.get("verify_ssl", False))
    ssl_warn_days = int(cfg.params.get("ssl_warn_days", 30))
    keyword = str(cfg.params.get("keyword") or "").strip()
    expected_status = cfg.params.get("expected_status") or [200, 201, 204, 301, 302, 303, 307, 308]
    expected_codes = {int(c) for c in expected_status}

    t0 = time.perf_counter()
    tls_info: Dict[str, Any] = {}
    conn: Optional[http.client.HTTPConnection] = None

    try:
        if scheme == "https":
            # Inspect TLS certificate first (gives expiry days even on self-signed internal certs)
            tls_info = inspect_tls_sync(
                target_host,
                target_port,
                timeout,
                server_hostname=host_header,
                verify_ssl=verify_ssl,
            )
            ctx = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(target_host, target_port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(target_host, target_port, timeout=timeout)

        headers = {
            "Host": host_header,
            "User-Agent": "NetServiceHealthChecker/1.0",
            "Accept": "*/*",
            "Connection": "close",
        }
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        status_code = resp.status
        reason = resp.reason
        body_bytes = resp.read(65536) if method != "HEAD" else b""
        latency = round((time.perf_counter() - t0) * 1000.0, 2)

        body_text = body_bytes.decode("utf-8", errors="replace")
        details: Dict[str, Any] = {
            "url": url,
            "status_code": status_code,
            "reason": reason,
            "content_length": len(body_bytes),
        }
        if tls_info:
            details["tls"] = tls_info

        warnings: List[str] = []
        status = "ok"

        if status_code not in expected_codes:
            status = "down" if status_code >= 500 else "warn"
            warnings.append(f"HTTP {status_code} {reason}（非預期狀態碼）")

        if keyword:
            matched = keyword in body_text
            details["keyword_matched"] = matched
            if not matched:
                status = "warn" if status == "ok" else status
                warnings.append(f"回應內容未包含關鍵字 '{keyword}'")

        days = tls_info.get("days_remaining")
        if days is not None:
            if days < 0:
                status = "down"
                warnings.append(f"SSL 憑證已過期 ({days} 天)")
            elif days <= ssl_warn_days:
                if status == "ok":
                    status = "warn"
                warnings.append(f"SSL 憑證將於 {days} 天後到期")

        if not warnings:
            ssl_note = f" | SSL 剩餘 {days} 天" if days is not None else ""
            msg = f"HTTP {status_code} {reason} ({latency}ms){ssl_note}"
        else:
            msg = f"HTTP {status_code} ({latency}ms) — " + "；".join(warnings)

        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="web",
            status=status,
            latency_ms=latency,
            port=target_port,
            message=msg,
            details=details,
        )
    except Exception as exc:
        latency = round((time.perf_counter() - t0) * 1000.0, 2)
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="web",
            status="down",
            latency_ms=latency,
            port=target_port,
            message=f"Web 檢查失敗 ({url})：{exc}",
            details={"url": url, "error": str(exc)},
        )
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


async def probe_web(host: str, cfg: ServiceCheckConfig, default_timeout: float) -> ServiceCheckResult:
    timeout = cfg.timeout or default_timeout
    return await asyncio.to_thread(_probe_web_sync, host, cfg, timeout)


# ============================================================================
# 7. Database Protocol Handshake Probes (PostgreSQL/MySQL/MSSQL/Redis/Oracle/Mongo)
# ============================================================================

async def _handshake_postgresql(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> Tuple[bool, str, Dict[str, Any]]:
    # PostgreSQL SSLRequest: length=8, code=80877103 (0x04d2162f)
    writer.write(struct.pack("!II", 8, 80877103))
    await asyncio.wait_for(writer.drain(), timeout=timeout)
    resp = await asyncio.wait_for(reader.read(1), timeout=timeout)
    if resp == b"S":
        return True, "PostgreSQL 握手正常 (SSL 支援)", {"engine": "postgresql", "ssl_supported": True}
    if resp == b"N":
        return True, "PostgreSQL 握手正常 (非 SSL)", {"engine": "postgresql", "ssl_supported": False}
    return False, f"PostgreSQL 非預期回應: {resp!r}", {"engine": "postgresql"}


async def _handshake_mysql(reader: asyncio.StreamReader, _writer: asyncio.StreamWriter, timeout: float) -> Tuple[bool, str, Dict[str, Any]]:
    hdr = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
    pkt_len = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    payload = await asyncio.wait_for(reader.readexactly(min(pkt_len, 1024)), timeout=timeout)
    if not payload:
        return False, "MySQL 未回傳 Greeting 封包", {"engine": "mysql"}
    proto = payload[0]
    if proto == 0xFF:
        err_msg = payload[3:].decode("utf-8", errors="replace").strip()
        return True, f"MySQL 服務在線（連線限制：{err_msg[:60]}）", {"engine": "mysql", "error_packet": err_msg}
    nul_idx = payload.find(b"\x00", 1)
    version = payload[1:nul_idx].decode("ascii", errors="replace") if nul_idx > 1 else "unknown"
    return True, f"MySQL/MariaDB 正常 (v{version})", {"engine": "mysql", "protocol": proto, "version": version}


async def _handshake_mssql(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> Tuple[bool, str, Dict[str, Any]]:
    # TDS 7.x PRELOGIN packet (type=0x12, status=0x01)
    # Option 0: VERSION (offset 11, len 6), Option 1: ENCRYPTION (offset 17, len 1), Terminator 0xFF
    prelogin_body = (
        struct.pack("!BHH", 0x00, 11, 6)
        + struct.pack("!BHH", 0x01, 17, 1)
        + b"\xFF"
        + struct.pack("!BBBBH", 1, 0, 0, 0, 0)
        + b"\x02"  # ENCRYPT_NOT_SUP
    )
    total_len = 8 + len(prelogin_body)
    tds_header = struct.pack("!BBHHBB", 0x12, 0x01, total_len, 0x0000, 0x01, 0x00)
    writer.write(tds_header + prelogin_body)
    await asyncio.wait_for(writer.drain(), timeout=timeout)
    resp_hdr = await asyncio.wait_for(reader.readexactly(8), timeout=timeout)
    resp_type = resp_hdr[0]
    resp_len = struct.unpack("!H", resp_hdr[2:4])[0]
    body = b""
    if resp_len > 8:
        body = await asyncio.wait_for(reader.read(min(resp_len - 8, 1024)), timeout=timeout)
    if resp_type != 0x04:
        return False, f"MSSQL 非預期 TDS 回應類型 0x{resp_type:02x}", {"engine": "mssql"}

    version_str = ""
    # Parse VERSION token (0x00) if present
    idx = 0
    while idx + 5 <= len(body) and body[idx] != 0xFF:
        tok = body[idx]
        off, length = struct.unpack("!HH", body[idx + 1 : idx + 5])
        if tok == 0x00 and length >= 4 and off + 4 <= len(body):
            maj, minor = body[off], body[off + 1]
            build = struct.unpack("!H", body[off + 2 : off + 4])[0]
            version_str = f"{maj}.{minor}.{build}"
            break
        idx += 5
    note = f"MSSQL TDS 正常" + (f" (v{version_str})" if version_str else "")
    return True, note, {"engine": "mssql", "version": version_str}


async def _handshake_redis(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> Tuple[bool, str, Dict[str, Any]]:
    writer.write(b"*1\r\n$4\r\nPING\r\n")
    await asyncio.wait_for(writer.drain(), timeout=timeout)
    line = await asyncio.wait_for(reader.readline(), timeout=timeout)
    text = line.decode("utf-8", errors="replace").strip()
    if text.upper().startswith("+PONG"):
        return True, "Redis PING -> +PONG 正常", {"engine": "redis", "auth_required": False}
    if text.upper().startswith("-NOAUTH") or "AUTH" in text.upper():
        return True, "Redis 在線（需密碼驗證 NOAUTH）", {"engine": "redis", "auth_required": True}
    return False, f"Redis 非預期回應: {text[:60]}", {"engine": "redis", "raw": text[:60]}


async def _handshake_oracle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> Tuple[bool, str, Dict[str, Any]]:
    connect_data = b"(DESCRIPTION=(CONNECT_DATA=(COMMAND=ping)))"
    pkt_len = 58 + len(connect_data)
    tns_hdr = struct.pack(
        "!HHBBHHHHHHHHHHIIHH",
        pkt_len, 0, 1, 0,       # len, checksum, type=CONNECT(1), reserved
        315, 300, 0, 8192, 32767, 0x4F98, 0, 1,
        len(connect_data), 58,  # connect data len & offset
        0, 0, 0, 0,
    )
    writer.write(tns_hdr + connect_data)
    await asyncio.wait_for(writer.drain(), timeout=timeout)
    resp = await asyncio.wait_for(reader.read(512), timeout=timeout)
    if len(resp) >= 8 and resp[4] in (2, 4, 5, 11):  # ACCEPT, REFUSE, REDIRECT, RESEND
        tns_types = {2: "ACCEPT", 4: "REFUSE", 5: "REDIRECT", 11: "RESEND"}
        tname = tns_types.get(resp[4], str(resp[4]))
        return True, f"Oracle TNS Listener 回應正常 ({tname})", {"engine": "oracle", "tns_type": tname}
    return True, "Oracle 1521 TCP 開啟", {"engine": "oracle"}


async def _handshake_mongodb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float) -> Tuple[bool, str, Dict[str, Any]]:
    # OP_MSG (opcode=2013) sending BSON {"ping": 1, "$db": "admin"}
    bson_doc = (
        b"\x10ping\x00\x01\x00\x00\x00"  # int32 ping=1
        + b"\x02$db\x00\x06\x00\x00\x00admin\x00"  # string $db="admin"
        + b"\x00"
    )
    bson_doc = struct.pack("<i", len(bson_doc) + 4) + bson_doc
    body = struct.pack("<IB", 0, 0) + bson_doc  # flagBits=0, sectionKind=0
    msg_len = 16 + len(body)
    header = struct.pack("<iiii", msg_len, 1, 0, 2013)
    writer.write(header + body)
    await asyncio.wait_for(writer.drain(), timeout=timeout)
    resp_hdr = await asyncio.wait_for(reader.readexactly(16), timeout=timeout)
    resp_len, _req_id, resp_to, opcode = struct.unpack("<iiii", resp_hdr)
    if resp_to == 1 and opcode == 2013 and resp_len >= 16:
        return True, "MongoDB OP_MSG ping 回應正常", {"engine": "mongodb", "opcode": opcode}
    return False, f"MongoDB 非預期回應 (opcode={opcode})", {"engine": "mongodb"}


async def probe_db(host: str, cfg: ServiceCheckConfig, default_timeout: float) -> ServiceCheckResult:
    timeout = cfg.timeout or default_timeout
    engine = str(cfg.params.get("engine") or "postgresql").strip().lower()
    port = int(cfg.port or DB_ENGINE_DEFAULT_PORTS.get(engine, 5432))

    t0 = time.perf_counter()
    writer: Optional[asyncio.StreamWriter] = None
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        if engine in ("postgresql", "postgres", "pg"):
            ok, msg, details = await _handshake_postgresql(reader, writer, timeout)
        elif engine in ("mysql", "mariadb"):
            ok, msg, details = await _handshake_mysql(reader, writer, timeout)
        elif engine in ("mssql", "sqlserver"):
            ok, msg, details = await _handshake_mssql(reader, writer, timeout)
        elif engine == "redis":
            ok, msg, details = await _handshake_redis(reader, writer, timeout)
        elif engine == "oracle":
            ok, msg, details = await _handshake_oracle(reader, writer, timeout)
        elif engine in ("mongodb", "mongo"):
            ok, msg, details = await _handshake_mongodb(reader, writer, timeout)
        else:
            ok, msg, details = True, f"DB ({engine}) TCP:{port} 開啟", {"engine": engine}

        latency = round((time.perf_counter() - t0) * 1000.0, 2)
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="db",
            status="ok" if ok else "warn",
            latency_ms=latency,
            port=port,
            message=f"{msg} ({latency}ms)",
            details={"port": port, **details},
        )
    except asyncio.TimeoutError:
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="db",
            status="down",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            port=port,
            message=f"DB ({engine}) 連線逾時 ({host}:{port})",
            details={"engine": engine, "port": port},
        )
    except ConnectionRefusedError:
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="db",
            status="down",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            port=port,
            message=f"DB ({engine}) 連線被拒絕 ({host}:{port})",
            details={"engine": engine, "port": port},
        )
    except Exception as exc:
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type="db",
            status="down",
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            port=port,
            message=f"DB ({engine}) 檢查失敗：{exc}",
            details={"engine": engine, "port": port},
        )
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


# ============================================================================
# Dispatcher
# ============================================================================

async def run_service_probe(
    host: str,
    cfg: ServiceCheckConfig,
    default_timeout: float = 3.0,
) -> ServiceCheckResult:
    if not cfg.enabled:
        return ServiceCheckResult(
            name=cfg.resolved_name(),
            type=cfg.type,
            status="skipped",
            port=cfg.port,
            message="已停用",
        )
    stype = cfg.type.lower()
    if stype == "ad":
        return await probe_ad(host, cfg, default_timeout)
    if stype == "dns":
        return await probe_dns(host, cfg, default_timeout)
    if stype == "dhcp":
        return await probe_dhcp(host, cfg, default_timeout)
    if stype in ("web", "http", "https"):
        return await probe_web(host, cfg, default_timeout)
    if stype == "db":
        return await probe_db(host, cfg, default_timeout)
    return await probe_tcp(host, cfg, default_timeout)
