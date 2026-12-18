#!/usr/bin/env python3
"""Authenticated web dashboard adapter for an installed KEN-NET server."""
from __future__ import annotations

import base64
from bisect import bisect_left
import datetime as dt
from collections import deque
import hashlib
import hmac
import http.cookies
import inspect
import json
import mimetypes
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

ROOT = Path(__file__).resolve().parent
try:
    DASHBOARD_TIME_ZONE = ZoneInfo("Africa/Casablanca")
except ZoneInfoNotFoundError:
    # Windows development environments may not include the IANA timezone DB.
    DASHBOARD_TIME_ZONE = dt.timezone(dt.timedelta(hours=1), name="Africa/Casablanca")
CORE_PATH = Path(os.environ.get("KENNET_CORE_PATH", "/opt/kennet-panel"))
if not (CORE_PATH / "services_manager.py").is_file():
    CORE_PATH = ROOT.parent
sys.path.insert(0, str(CORE_PATH))
STATIC = ROOT / "static"
CONFIG_PATH = Path(os.environ.get("KENNET_WEB_CONFIG", "/etc/kennet-web-dashboard/auth.json"))
DATA_DIR = Path(os.environ.get("KENNET_WEB_DATA", "/var/lib/kennet-web-dashboard"))
EVENTS_PATH = DATA_DIR / "events.jsonl"
METRICS_PATH = DATA_DIR / "metrics.jsonl"
LAST_SEEN_PATH = DATA_DIR / "account_last_seen.json"
SESSION_COOKIE = "kennet_web_session"
SESSION_TTL = 8 * 60 * 60
COOKIE_SECURE = os.environ.get("KENNET_WEB_COOKIE_SECURE", "1") != "0"
NAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
PROTOCOLS = ("ssh", "vless", "vmess", "trojan", "shadowsocks", "openvpn", "udp", "wireguard", "dnstt")
PROTOCOL_LABELS = {"ssh": "SSH", "vless": "VLESS", "vmess": "VMess", "trojan": "Trojan",
                   "shadowsocks": "Shadowsocks", "openvpn": "OpenVPN", "udp": "UDP Custom",
                   "wireguard": "WireGuard", "dnstt": "DNSTT"}
SYSTEM_SERVICES = ("ssh", "xray", "haproxy", "nginx", "kennet-dropbear", "openvpn-server@server-tcp",
                   "openvpn-server@server-udp", "kennet-udp-custom", "wg-quick@wg0", "kennet-dnstt-router")
ACCOUNT_SERVICES = {
    "ssh": ("ssh",), "vless": ("xray",), "vmess": ("xray",), "trojan": ("xray",),
    "shadowsocks": ("xray",), "openvpn": ("openvpn-server@server-tcp",),
    "udp": ("kennet-udp-custom",), "wireguard": ("wg-quick@wg0",),
    "dnstt": ("kennet-dnstt-router",),
}
_sessions: dict[str, dict[str, object]] = {}
_login_attempts: dict[str, list[float]] = {}
_auth_lock = threading.RLock()
_sample_lock = threading.Lock()
_events_lock = threading.Lock()
_accounts_lock = threading.Lock()
_last_net: tuple[int, int, float] | None = None
_last_cpu: tuple[int, int] | None = None
_last_sample = 0.0
_last_metrics_compact = 0.0
METRICS_COMPACT_INTERVAL = 24 * 60 * 60
EVENTS_RETENTION_SECONDS = 30 * 24 * 60 * 60
_last_events_prune = 0.0
_cache_lock = threading.Lock()
_overview_refresh_lock = threading.Lock()
_account_cache: tuple[float, list[dict]] | None = None
ACCOUNT_CACHE_TTL = 10
OVERVIEW_CACHE_TTL = 15
_metrics_cache_lock = threading.Lock()
_metrics_cache_signature: tuple[str, int, int, int] | None = None
_metrics_cache_rows: tuple[tuple[float, int, int, float, float, int | None], ...] = ()
_last_seen_lock = threading.RLock()
_last_seen_cache: dict[str, str] | None = None
_overview_cache: tuple[float, dict] | None = None
_settings_jobs: dict[str, dict[str, object]] = {}
_settings_jobs_lock = threading.RLock()


def _modules():
    import services_manager
    import panel
    return services_manager, panel


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _read_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _atomic_json(path: Path, value: object, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(6)}")
    try:
        temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def configure_password(password: str, config_path: Path = CONFIG_PATH) -> None:
    if len(password) < 14 or len(password) > 256:
        raise ValueError("The administrator password must be between 14 and 256 characters.")
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=1, dklen=64, maxmem=128 * 1024 * 1024)
    _atomic_json(config_path, {"version": 1, "salt": base64.b64encode(salt).decode(),
                               "password_hash": base64.b64encode(digest).decode(),
                               "created_at": dt.datetime.now(dt.timezone.utc).isoformat()})


def _verify_password(candidate: str) -> bool:
    config = _read_json(CONFIG_PATH, {})
    try:
        salt = base64.b64decode(config["salt"], validate=True)
        expected = base64.b64decode(config["password_hash"], validate=True)
    except (KeyError, ValueError, TypeError):
        return False
    actual = hashlib.scrypt(candidate.encode(), salt=salt, n=32768, r=8, p=1, dklen=len(expected), maxmem=128 * 1024 * 1024)
    return hmac.compare_digest(actual, expected)


def _audit(action: str, *, protocol: str = "", username: str = "", result: str = "success") -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    entry = {"time": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
             "action": action[:80], "protocol": protocol, "username": username[:32], "result": result}
    with _events_lock:
        with EVENTS_PATH.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
        os.chmod(EVENTS_PATH, 0o600)


def _proc_mem() -> dict[str, int]:
    values = {}
    for line in Path("/proc/meminfo").read_text(encoding="ascii").splitlines():
        key, rest = line.split(":", 1)
        values[key] = int(rest.strip().split()[0]) * 1024
    total = values.get("MemTotal", 0)
    available = values.get("MemAvailable", total)
    return {"total": total, "used": max(0, total - available)}


def _proc_cpu() -> tuple[int, int]:
    fields = Path("/proc/stat").read_text(encoding="ascii").splitlines()[0].split()[1:]
    nums = [int(x) for x in fields]
    idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
    return sum(nums), idle


def _network_bytes() -> tuple[int, int]:
    rx = tx = 0
    # Prefer the interface carrying the default IPv4 route. Summing every
    # non-loopback interface can double-count packets on bridge/veth devices.
    default_interfaces: set[str] = set()
    try:
        routes = Path("/proc/net/route").read_text(encoding="ascii").splitlines()[1:]
        candidates = []
        for route in routes:
            fields = route.split()
            if len(fields) >= 8 and fields[1] == "00000000":
                flags = int(fields[3], 16)
                if flags & 1:
                    candidates.append((int(fields[6]), fields[0]))
        if candidates:
            best_metric = min(metric for metric, _ in candidates)
            default_interfaces = {iface for metric, iface in candidates if metric == best_metric}
    except (OSError, ValueError, IndexError):
        pass
    for line in Path("/proc/net/dev").read_text(encoding="ascii").splitlines()[2:]:
        iface, counters = line.split(":", 1)
        iface = iface.strip()
        if iface == "lo" or (default_interfaces and iface not in default_interfaces):
            continue
        numbers = [int(x) for x in counters.split()]
        if len(numbers) >= 9:
            rx += numbers[0]
            tx += numbers[8]
    return rx, tx


def _sample_metrics() -> dict:
    global _last_net, _last_cpu, _last_sample
    now = time.time()
    with _sample_lock:
        rx, tx = _network_bytes()
        cpu_total, cpu_idle = _proc_cpu()
        memory = _proc_mem()
        rx_rate = tx_rate = cpu_percent = 0.0
        elapsed = max(1.0, now - _last_sample) if _last_sample else 60.0
        if _last_net:
            rx_rate = max(0, rx - _last_net[0]) / elapsed
            tx_rate = max(0, tx - _last_net[1]) / elapsed
        if _last_cpu:
            total_delta, idle_delta = cpu_total - _last_cpu[0], cpu_idle - _last_cpu[1]
            cpu_percent = 100 * max(0, total_delta - idle_delta) / max(1, total_delta)
        disk = shutil.disk_usage("/")
        row = {"time": dt.datetime.fromtimestamp(now, dt.timezone.utc).isoformat(),
               "rx_total": rx, "tx_total": tx, "rx_rate": round(rx_rate, 2), "tx_rate": round(tx_rate, 2),
               "cpu": round(cpu_percent, 1), "ram_used": memory["used"], "ram_total": memory["total"],
               "disk_used": disk.used, "disk_total": disk.total}
        _last_net, _last_cpu, _last_sample = (rx, tx, now), (cpu_total, cpu_idle), now
        return row


def _persist_sample(row: dict) -> None:
    global _last_metrics_compact
    DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    with _sample_lock:
        with METRICS_PATH.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(row, separators=(",", ":")) + "\n")
        now = time.monotonic()
        if _last_metrics_compact and now - _last_metrics_compact < METRICS_COMPACT_INTERVAL:
            return
        cutoff = time.time() - 31 * 86400
        valid = []
        for line in METRICS_PATH.read_text(encoding="utf-8").splitlines()[-50000:]:
            try:
                item = json.loads(line)
                stamp = dt.datetime.fromisoformat(item["time"]).timestamp()
                if stamp >= cutoff:
                    valid.append(line)
            except (KeyError, TypeError, ValueError):
                continue
        temporary = METRICS_PATH.with_name(f".{METRICS_PATH.name}.{secrets.token_hex(6)}")
        try:
            temporary.write_text("\n".join(valid) + "\n", encoding="utf-8")
            os.chmod(temporary, 0o600)
            os.replace(temporary, METRICS_PATH)
        finally:
            temporary.unlink(missing_ok=True)
        _last_metrics_compact = now


def _metrics_worker() -> None:
    while True:
        try:
            sample = _sample_metrics()
            try:
                active = [account for account in _all_accounts() if account["status"] == "ACTIVE"]
                sample["online_available"] = all(account.get("connections") is not None for account in active)
                sample["online_sessions"] = _connected_session_count(active) if sample["online_available"] else None
            except Exception:
                sample["online_available"] = False
                sample["online_sessions"] = None
            _persist_sample(sample)
            _prune_old_events()
        except (OSError, ValueError, IndexError, KeyError):
            pass
        time.sleep(60)


def _prune_old_events() -> None:
    """Compact event history daily and retain the latest 30 days only."""
    global _last_events_prune
    now = time.monotonic()
    if now - _last_events_prune < 24 * 60 * 60:
        return
    cutoff = time.time() - EVENTS_RETENTION_SECONDS
    with _events_lock:
        if not EVENTS_PATH.exists():
            _last_events_prune = now
            return
        retained = []
        for line in EVENTS_PATH.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
                stamp = dt.datetime.fromisoformat(row["time"]).timestamp()
                if stamp >= cutoff:
                    retained.append(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
            except (KeyError, TypeError, ValueError):
                continue
        temporary = EVENTS_PATH.with_name(f".{EVENTS_PATH.name}.{secrets.token_hex(6)}")
        try:
            temporary.write_text("\n".join(retained) + ("\n" if retained else ""), encoding="utf-8")
            os.chmod(temporary, 0o600)
            os.replace(temporary, EVENTS_PATH)
        finally:
            temporary.unlink(missing_ok=True)
        _last_events_prune = now


def start_metrics() -> None:
    if os.environ.get("KENNET_WEB_DISABLE_METRICS") == "1":
        return
    thread = threading.Thread(target=_metrics_worker, name="kennet-web-metrics", daemon=True)
    thread.start()


def _service_state(unit: str) -> str:
    try:
        result = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=2)
        value = (result.stdout or "").strip().lower()
        return value if value else "inactive"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def _wireguard_live_peers(interface: str) -> dict[str, bool]:
    """Read one interface snapshot and map peer public keys to live handshakes."""
    result = subprocess.run(["wg", "show", interface, "dump"], capture_output=True, text=True,
                            check=False, timeout=3)
    if result.returncode:
        raise RuntimeError("تعذر قراءة حالة WireGuard")
    now = time.time()
    peers = {}
    for row in result.stdout.splitlines()[1:]:
        fields = row.split("\t")
        if len(fields) > 4:
            try:
                handshake = int(fields[4])
            except ValueError:
                continue
            peers[fields[0]] = handshake > 0 and now - handshake < 180
    return peers


def _load_all_accounts() -> list[dict]:
    services, _ = _modules()
    raw = services.state().get("accounts", {})
    records = []
    now = dt.datetime.now().astimezone()
    for username, item in raw.items():
        if not isinstance(item, dict):
            continue
        protocol = str(item.get("protocol", "")).casefold()
        if protocol not in PROTOCOLS:
            continue
        expires = str(item.get("expires_at", ""))
        try:
            expiry_dt = (dt.datetime.combine(dt.date.fromisoformat(expires), dt.time.min, tzinfo=now.tzinfo)
                         if len(expires) == 10 else dt.datetime.fromisoformat(expires).astimezone(now.tzinfo))
            remaining = max(0, (expiry_dt.date() - now.date()).days)
            expired = expiry_dt <= now
        except (ValueError, TypeError):
            remaining, expired = None, False
        disabled = bool(item.get("disabled"))
        records.append({"username": username, "protocol": protocol, "protocol_label": PROTOCOL_LABELS[protocol],
                        "expires_at": expires or None, "days_remaining": remaining,
                        "status": "EXPIRED" if expired else ("SUSPENDED" if disabled else "ACTIVE"),
                        "trial": bool(item.get("trial")), "disabled": disabled,
                        "max_ips": item.get("max_ips") if protocol == "ssh" else None,
                        "_source": "services"})
    try:
        import wireguard_manager
        peers = wireguard_manager.list_peers()
        wg_measured = True
        wg_counts = {}
        interfaces: dict[str, dict[str, bool] | None] = {}
        for username, item in peers.items():
            interface = str(item.get("interface", "wg0"))
            try:
                if interface not in interfaces:
                    interfaces[interface] = _wireguard_live_peers(interface)
                live = interfaces[interface]
                connected = bool(live is not None and live.get(str(item.get("public_key", "")), False))
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                interfaces[interface] = None
                wg_counts[username] = None
            else:
                wg_counts[username] = int(connected)
            records.append(_external_record(username, "wireguard", item, "wireguard"))
    except (ImportError, OSError, ValueError, json.JSONDecodeError):
        wg_measured = False
        wg_counts = {}
    try:
        import dnstt_manager
        for username, item in dnstt_manager.list_accounts().items():
            records.append(_external_record(username, "dnstt", item, "dnstt"))
    except (ImportError, OSError, ValueError, json.JSONDecodeError):
        pass
    ovpn_measured = False
    try:
        import openvpn_manager
        openvpn_manager.connected_sessions()
        ovpn_records = {name: record for name, record in raw.items()
                        if isinstance(record, dict) and record.get("protocol") == "openvpn"}
        ovpn_counts = {name: 0 for name in ovpn_records}
        cn_users = {record.get("cert_cn"): name for name, record in ovpn_records.items() if record.get("cert_cn")}
        for status_file in (Path("/run/openvpn-server/status-server-tcp.log"), Path("/run/openvpn-server/status-server-udp.log")):
            try:
                status_lines = status_file.read_text(encoding="utf-8", errors="replace").splitlines()
                ovpn_measured = True
                for line in status_lines:
                    fields = line.split(",")
                    if len(fields) > 1 and fields[0] == "CLIENT_LIST" and fields[1] in cn_users:
                        ovpn_counts[cn_users[fields[1]]] += 1
            except OSError:
                pass
    except (ImportError, OSError, ValueError, subprocess.SubprocessError):
        ovpn_counts = {}
    connections: dict[tuple[str, str], int] = {}
    measured_connections: set[str] = set()
    try:
        for proto in ("ssh", "vless", "vmess", "trojan", "shadowsocks"):
            try:
                active = services.active_connections(proto)
                connections.update({(proto, user): count for user, count in active.items()})
                measured_connections.add(proto)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, json.JSONDecodeError):
                pass
    except (OSError, RuntimeError, ValueError):
        pass
    for record in records:
        proto, user = record["protocol"], record["username"]
        record["connections"] = (ovpn_counts.get(user, 0) if proto == "openvpn" and ovpn_measured else
                                  wg_counts.get(user, 0) if proto == "wireguard" and wg_measured else
                                  connections.get((proto, user), 0) if proto in measured_connections else None)
        record.pop("_source", None)
    _attach_last_seen(records)
    return sorted(records, key=lambda x: (x["protocol"], x["username"].casefold()))


def _all_accounts() -> list[dict]:
    """Cache the expensive account/session snapshot to coalesce concurrent reads."""
    global _account_cache
    now = time.monotonic()
    with _accounts_lock:
        if _account_cache and now - _account_cache[0] < ACCOUNT_CACHE_TTL:
            return _account_cache[1]
        rows = _load_all_accounts()
        _account_cache = (time.monotonic(), rows)
        return rows


def _account_page(accounts: list[dict], params: dict[str, list[str]]) -> dict:
    """Filter account rows and return one bounded page for the dashboard."""
    total_accounts = len(accounts)
    protocol = (params.get("protocol", [""])[0] or "").casefold()
    query = (params.get("q", [""])[0] or "").strip().casefold()
    status = (params.get("status", [""])[0] or "").casefold()
    protocol_counts = {"all": len(accounts), **{key: 0 for key in PROTOCOLS}}
    for account in accounts:
        protocol_counts[account["protocol"]] = protocol_counts.get(account["protocol"], 0) + 1
    if protocol in PROTOCOLS:
        accounts = [account for account in accounts if account["protocol"] == protocol]
    if query:
        accounts = [account for account in accounts if query in " ".join((
            str(account.get("username", "")), str(account.get("protocol_label", "")),
            str(account.get("status", "")))).casefold()]
    if status == "online":
        accounts = [account for account in accounts if int(account.get("connections") or 0) > 0]
    elif status == "expired":
        accounts = [account for account in accounts if account.get("status") == "EXPIRED"]
    elif status == "expiring":
        accounts = [account for account in accounts if account.get("status") != "EXPIRED" and
                    account.get("days_remaining") is not None and 0 <= int(account["days_remaining"]) <= 3]
    try:
        page_size = min(20, max(1, int(params.get("page_size", ["20"])[0])))
        page = max(1, int(params.get("page", ["1"])[0]))
    except (ValueError, TypeError):
        page_size, page = 20, 1
    matched_total = len(accounts)
    page_count = max(1, (matched_total + page_size - 1) // page_size)
    page = min(page, page_count)
    start = (page - 1) * page_size
    list_fields = ("username", "protocol", "protocol_label", "trial", "status", "connections",
                   "days_remaining", "expires_at", "last_seen")
    page_rows = [{key: account.get(key) for key in list_fields} for account in accounts[start:start + page_size]]
    return {"accounts": page_rows, "protocol_counts": protocol_counts,
            "total": total_accounts,
            "matched_total": matched_total, "page": page, "page_size": page_size,
            "page_count": page_count}


def _attach_last_seen(records: list[dict]) -> None:
    """Persist the latest observed live session for account list and detail views."""
    global _last_seen_cache
    with _last_seen_lock:
        if _last_seen_cache is None:
            stored = _read_json(LAST_SEEN_PATH, {})
            _last_seen_cache = stored if isinstance(stored, dict) else {}
        changed = False
        now = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        for item in records:
            key = f"{item['protocol']}:{item['username']}"
            count = item.get("connections")
            if isinstance(count, int) and count > 0 and _last_seen_cache.get(key) != now:
                _last_seen_cache[key] = now
                changed = True
            item["last_seen"] = _last_seen_cache.get(key)
        if changed:
            try:
                _atomic_json(LAST_SEEN_PATH, _last_seen_cache)
            except OSError:
                pass


def _external_record(username: str, protocol: str, item: dict, source: str) -> dict:
    expires = str(item.get("expires_at", ""))
    try:
        today = dt.date.today()
        days = max(0, (dt.date.fromisoformat(expires[:10]) - today).days)
        expired = dt.datetime.now().astimezone() >= (dt.datetime.fromisoformat(expires).astimezone()
                  if "T" in expires else dt.datetime.combine(dt.date.fromisoformat(expires), dt.time.min, tzinfo=dt.datetime.now().astimezone().tzinfo))
    except (ValueError, TypeError):
        days, expired = None, False
    disabled = bool(item.get("disabled"))
    return {"username": username, "protocol": protocol, "protocol_label": PROTOCOL_LABELS[protocol],
            "expires_at": expires or None, "days_remaining": days,
            "status": "EXPIRED" if expired else ("SUSPENDED" if disabled else "ACTIVE"),
            "trial": bool(item.get("trial")), "disabled": disabled,
            "connections": 0 if protocol == "wireguard" and item.get("connected") else None,
            "_source": source}


def _overview(force: bool = False) -> dict:
    global _overview_cache
    with _cache_lock:
        if not force and _overview_cache and time.monotonic() - _overview_cache[0] < OVERVIEW_CACHE_TTL:
            return _overview_cache[1]
    # Single-flight expensive snapshots: a burst of simultaneous dashboard
    # requests performs one system/account scan instead of one scan per thread.
    with _overview_refresh_lock:
        with _cache_lock:
            if not force and _overview_cache and time.monotonic() - _overview_cache[0] < OVERVIEW_CACHE_TTL:
                return _overview_cache[1]
        return _build_overview()


def _build_overview() -> dict:
    global _overview_cache
    services, panel = _modules()
    state = services.state()
    accounts = _all_accounts()
    active = [x for x in accounts if x["status"] == "ACTIVE"]
    # Count live client sessions rather than accounts that have at least one
    # connection. A single account may have multiple simultaneous sessions.
    online = _connected_session_count(active)
    expired = sum(x["status"] == "EXPIRED" for x in accounts)
    expiring = sum(x["status"] == "ACTIVE" and x.get("days_remaining") is not None and x["days_remaining"] <= 3 for x in accounts)
    cpu_text, _, _ = panel._system_metrics()
    sample = _sample_metrics()
    uptime_seconds = 0
    try:
        uptime_seconds = int(float(Path("/proc/uptime").read_text().split()[0]))
    except (OSError, ValueError, IndexError):
        pass
    info = _system_info(state, sample, cpu_text, uptime_seconds)
    services_status = [{"unit": unit, "name": _service_label(unit), "status": _service_state(unit)} for unit in SYSTEM_SERVICES]
    recent = list(reversed(_read_events()))[:8]
    alerts = _account_alerts(accounts)
    payload = {"cards": {"total": len(accounts), "online": online, "expiring": expiring, "expired": expired},
               "system": info, "services": services_status, "recent_events": recent, "alerts": alerts[:8],
               "domain": state.get("domain", ""), "version": _installed_version()}
    with _cache_lock:
        _overview_cache = (time.monotonic(), payload)
    return payload


def _connected_session_count(active_accounts: list[dict]) -> int:
    """Count measured active client sessions, including multiple sessions per account."""
    return sum(max(0, int(account.get("connections") or 0)) for account in active_accounts)


def _live_metrics() -> dict:
    """Return lightweight live counters without loading account/service state."""
    sample = _sample_metrics()
    uptime_seconds = 0
    try:
        uptime_seconds = int(float(Path("/proc/uptime").read_text(encoding="ascii").split()[0]))
    except (OSError, ValueError, IndexError):
        pass
    return {"system": _system_info({}, sample, "", uptime_seconds)}


def _installed_version() -> str:
    for path in (CORE_PATH / "BUILD", CORE_PATH / "VERSION"):
        try:
            text = path.read_text(encoding="utf-8").strip()
            if text:
                match = re.match(r"(\d+\.\d+\.\d+)", text)
                if match:
                    return match.group(1)
        except OSError:
            continue
    return "—"


def _system_info(state: dict, sample: dict, cpu_text: str, uptime_seconds: int) -> dict:
    os_name = "Unknown Linux"
    try:
        os_release = {}
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                os_release[key] = value.strip('"')
        os_name = os_release.get("PRETTY_NAME", "Unknown Linux")
    except OSError:
        pass
    days, rem = divmod(max(0, uptime_seconds), 86400)
    hours, rem = divmod(rem, 3600)
    return {"os": os_name, "hostname": socket.gethostname(), "domain": state.get("domain") or "غير مضبوط",
            "cpu": sample.get("cpu", 0), "load": cpu_text, "ram_used": sample.get("ram_used", 0),
            "ram_total": sample.get("ram_total", 0), "ram_percent": round(100*sample.get("ram_used", 0)/max(1,sample.get("ram_total",1)),1),
            "disk_used": sample.get("disk_used",0), "disk_total": sample.get("disk_total",0),
            "disk_percent": round(100*sample.get("disk_used",0)/max(1,sample.get("disk_total",1)),1),
            "uptime": f"{days} يوم، {hours} ساعة", "rx_rate": sample.get("rx_rate",0), "tx_rate": sample.get("tx_rate",0)}


def _service_label(unit: str) -> str:
    return {"ssh": "OpenSSH", "xray": "Xray Core", "haproxy": "بوابة HAProxy", "nginx": "Nginx",
            "kennet-dropbear": "Dropbear", "openvpn-server@server-tcp": "OpenVPN TCP",
            "openvpn-server@server-udp": "OpenVPN UDP", "kennet-udp-custom": "UDP Custom",
            "wg-quick@wg0": "WireGuard", "kennet-dnstt-router": "DNSTT"}.get(unit, unit)


def _read_events() -> list[dict]:
    result = []
    cutoff = time.time() - EVENTS_RETENTION_SECONDS
    with _events_lock:
        if EVENTS_PATH.exists():
            with EVENTS_PATH.open("r", encoding="utf-8") as stream:
                lines = deque(stream, maxlen=10000)
        else:
            lines = ()
    for line in lines:
        try:
            row = json.loads(line)
            stamp = dt.datetime.fromisoformat(row["time"]).timestamp()
            if stamp >= cutoff:
                result.append(row)
        except (KeyError, TypeError, ValueError):
            continue
    return result


def _account_alerts(accounts: list[dict]) -> list[dict]:
    alerts = []
    for account in accounts:
        if account["status"] == "EXPIRED":
            alerts.append({"kind": "expired", "username": account["username"], "protocol": account["protocol_label"],
                           "message": "انتهت صلاحية الحساب"})
        elif account.get("days_remaining") is not None and account["days_remaining"] <= 3:
            alerts.append({"kind": "expiring", "username": account["username"], "protocol": account["protocol_label"],
                           "message": "تنتهي الصلاحية خلال " + str(account["days_remaining"]) + " يوم"})
    return alerts


def _metrics(range_name: str, online_range: str | None = None) -> dict:
    bucket_count, bucket_seconds = {"24h": (24, 3600), "7d": (7, 86400), "30d": (30, 86400)}.get(range_name, (0, 0))
    if not bucket_count:
        raise ValueError("نطاق الرسم غير صالح")
    now = time.time()
    online_range = online_range or range_name
    online_count, online_seconds = {"24h": (24, 3600), "7d": (7, 86400), "30d": (30, 86400)}.get(online_range, (0, 0))
    if not online_count:
        raise ValueError("نطاق إحصائيات المتصلين غير صالح")

    def range_cutoff(name: str, count: int, seconds: int) -> float:
        if name == "24h":
            return now - count * seconds
        local_now = dt.datetime.fromtimestamp(now, DASHBOARD_TIME_ZONE)
        next_midnight = local_now.replace(hour=0, minute=0, second=0, microsecond=0) + dt.timedelta(days=1)
        return (next_midnight - dt.timedelta(days=count)).timestamp()

    cutoff = range_cutoff(range_name, bucket_count, bucket_seconds)
    if online_range == "24h":
        # Use calendar-hour buckets so every column has an unambiguous hour
        # label (the current hour is naturally partial).
        local_now = dt.datetime.fromtimestamp(now, DASHBOARD_TIME_ZONE)
        current_hour = local_now.replace(minute=0, second=0, microsecond=0)
        online_cutoff = (current_hour - dt.timedelta(hours=online_count - 1)).timestamp()
    else:
        online_cutoff = range_cutoff(online_range, online_count, online_seconds)
    cache_key = str(METRICS_PATH)
    with _metrics_cache_lock:
        try:
            stat = METRICS_PATH.stat()
            signature = (cache_key, stat.st_ino, stat.st_size, stat.st_mtime_ns)
        except OSError:
            signature = (cache_key, 0, 0, 0)
        global _metrics_cache_signature, _metrics_cache_rows
        if signature != _metrics_cache_signature:
            parsed = []
            previous = None
            try:
                with METRICS_PATH.open("r", encoding="utf-8") as stream:
                    lines = deque(stream, maxlen=50000)
                for line in lines:
                    try:
                        item = json.loads(line)
                        timestamp = dt.datetime.fromisoformat(item["time"]).timestamp()
                        if previous is None:
                            rx_bytes = max(0, int(float(item.get("rx_rate", 0)) * 60))
                            tx_bytes = max(0, int(float(item.get("tx_rate", 0)) * 60))
                        else:
                            elapsed = max(0.0, timestamp - previous[0])
                            rx_bytes = max(0, int(item.get("rx_total", 0)) - int(previous[1].get("rx_total", 0)))
                            tx_bytes = max(0, int(item.get("tx_total", 0)) - int(previous[1].get("tx_total", 0)))
                            if elapsed > 15 * 60:
                                rx_bytes = max(0, int(float(item.get("rx_rate", 0)) * 60))
                                tx_bytes = max(0, int(float(item.get("tx_rate", 0)) * 60))
                        rx_rate = max(0.0, float(item.get("rx_rate", 0)))
                        tx_rate = max(0.0, float(item.get("tx_rate", 0)))
                        online_value = item.get("online_sessions")
                        online_sessions = (max(0, int(online_value))
                                           if item.get("online_available") is True and
                                           isinstance(online_value, (int, float)) and not isinstance(online_value, bool)
                                           else None)
                        parsed.append((timestamp, rx_bytes, tx_bytes, rx_rate, tx_rate, online_sessions))
                        previous = (timestamp, item)
                    except (ValueError, KeyError, TypeError):
                        continue
            except OSError:
                parsed = []
            _metrics_cache_rows = tuple(parsed)
            _metrics_cache_signature = signature
        metric_rows = _metrics_cache_rows

    # Keep every minute sample in the cache, then aggregate to the display
    # resolution: hourly for 24h and one calendar-day bucket for 7d/30d.
    buckets = [{"start_time": dt.datetime.fromtimestamp(cutoff + index * bucket_seconds, DASHBOARD_TIME_ZONE).isoformat(),
                "time": dt.datetime.fromtimestamp(cutoff + (index + 1) * bucket_seconds, DASHBOARD_TIME_ZONE).isoformat(),
                "rx_bytes": 0, "tx_bytes": 0, "rx_peak_mbps": 0.0, "tx_peak_mbps": 0.0,
                "sample_count": 0, "available": False}
               for index in range(bucket_count)]
    online_buckets = [{"start_time": dt.datetime.fromtimestamp(online_cutoff + index * online_seconds, DASHBOARD_TIME_ZONE).isoformat(),
                       "time": dt.datetime.fromtimestamp(online_cutoff + (index + 1) * online_seconds, DASHBOARD_TIME_ZONE).isoformat(),
                       "peak_sessions": 0, "session_total": 0, "sample_count": 0, "reading_count": 0, "available": False}
                      for index in range(online_count)]
    retention_start = None
    window_start = bisect_left(metric_rows, (min(cutoff, online_cutoff),))
    for timestamp, rx_bytes, tx_bytes, rx_rate, tx_rate, online_sessions in metric_rows[window_start:]:
        if timestamp >= cutoff:
            index = int((timestamp - cutoff) // bucket_seconds)
        else:
            index = -1
        if 0 <= index < bucket_count:
            if retention_start is None:
                retention_start = dt.datetime.fromtimestamp(timestamp, dt.timezone.utc).isoformat()
            bucket = buckets[index]
            bucket["rx_bytes"] += rx_bytes
            bucket["tx_bytes"] += tx_bytes
            bucket["rx_peak_mbps"] = max(bucket["rx_peak_mbps"], rx_rate * 8 / 1_000_000)
            bucket["tx_peak_mbps"] = max(bucket["tx_peak_mbps"], tx_rate * 8 / 1_000_000)
            bucket["sample_count"] += 1
            bucket["available"] = True
        if timestamp >= online_cutoff:
            online_index = int((timestamp - online_cutoff) // online_seconds)
        else:
            online_index = -1
        if 0 <= online_index < online_count:
            online_bucket = online_buckets[online_index]
            online_bucket["reading_count"] += 1
            if online_sessions is not None:
                online_bucket["session_total"] += online_sessions
                online_bucket["peak_sessions"] = max(online_bucket["peak_sessions"], online_sessions)
                online_bucket["sample_count"] += 1
                online_bucket["available"] = True

    for online_bucket in online_buckets:
        count = online_bucket.pop("sample_count")
        online_bucket["sample_count"] = count
        online_bucket["average_sessions"] = round(online_bucket.pop("session_total") / count, 1) if count else None

    return {"range": range_name, "samples": buckets,
            "online_range": online_range, "online_samples": online_buckets,
            "retention_starts": retention_start,
            "sample_interval_seconds": 60, "bucket_interval_seconds": bucket_seconds}


def _account_detail(protocol: str, username: str) -> dict:
    services, _ = _modules()
    if protocol not in PROTOCOLS or not NAME_RE.fullmatch(username):
        raise ValueError("الحساب غير صالح")
    summary = next((item for item in _all_accounts()
                    if item["protocol"] == protocol and item["username"] == username), None)
    if summary is None:
        raise ValueError("الحساب غير موجود")
    summary = {key: summary.get(key) for key in
               ("status", "connections", "days_remaining", "expires_at", "last_seen", "trial", "max_ips")}
    if protocol in {"ssh", "udp", "vless", "vmess", "trojan", "shadowsocks", "openvpn"}:
        record = services.account_details(protocol, username)
        safe = {k: v for k, v in record.items() if k not in {"profile_dir", "cert_cn"}}
        account_state = services.state().get("accounts", {}).get(username, {})
        safe["disabled"] = bool(account_state.get("disabled"))
        safe["status"] = "EXPIRED" if services.expiry_reached(str(account_state.get("expires_at", ""))) else ("SUSPENDED" if safe["disabled"] else "ACTIVE")
        if protocol == "ssh":
            safe["connections_data"] = [f"{services.state().get('domain','')}:22@{username}:{record.get('password','غير متاح')}",
                                        f"{services.state().get('domain','')}:80@{username}:{record.get('password','غير متاح')}",
                                        f"{services.state().get('domain','')}:443@{username}:{record.get('password','غير متاح')}",
                                        f"{services.state().get('domain','')}:1-65535@{username}:{record.get('password','غير متاح')}"]
        elif protocol in {"vless", "vmess", "trojan", "shadowsocks"}:
            safe["links"] = services.xray_account_fields(protocol, username, record, services.state().get("domain", ""))
        elif protocol == "openvpn":
            safe["profiles"] = _openvpn_profiles(username, record)
        return {"protocol": protocol, "username": username, "summary": summary, "details": safe}
    if protocol == "wireguard":
        import wireguard_manager
        peers = wireguard_manager.list_peers()
        record = peers.get(username)
        if not record:
            raise ValueError("الحساب غير موجود")
        details = wireguard_manager.peer_details(record.get("interface", "wg0"), username)
        profile_path = Path(str(record.get("profile", "")))
        if profile_path.is_file():
            details["client_profile"] = profile_path.read_text(encoding="utf-8")
        return {"protocol": protocol, "username": username, "summary": summary, "details": details}
    import dnstt_manager
    record = dnstt_manager.account_details(username)
    profile = Path(record.get("key_dir", "")) / "client" / "client.txt"
    safe = {k: v for k, v in record.items() if k not in {"key_dir", "service_user"}}
    if profile.is_file():
        safe["client_profile"] = profile.read_text(encoding="utf-8")
    return {"protocol": protocol, "username": username, "summary": summary, "details": safe}


def _openvpn_profiles(username: str, record: dict) -> dict:
    import openvpn_manager
    result = {}
    for name in openvpn_manager.PROFILES:
        path = Path(record.get("profile_dir", "")) / f"{name}.ovpn"
        if path.is_file():
            result[name] = path.read_text(encoding="utf-8")
    return result


def _create_account(body: dict) -> dict:
    services, _ = _modules()
    protocol = str(body.get("protocol", "")).casefold()
    username = str(body.get("username", "")).strip()
    if protocol not in PROTOCOLS or not NAME_RE.fullmatch(username):
        raise ValueError("اختر بروتوكولًا واسم حساب من 3 إلى 32 حرفًا إنجليزيًا أو رقمًا أو _")
    try:
        days = int(body.get("days", 30))
    except (ValueError, TypeError) as exc:
        raise ValueError("مدة الصلاحية يجب أن تكون رقمًا") from exc
    if not 1 <= days <= 3650:
        raise ValueError("المدة يجب أن تكون بين يوم واحد و3650 يومًا")
    trial = bool(body.get("trial", False))
    trial_minutes = None
    if trial:
        try:
            trial_minutes = int(body.get("trial_minutes", 0))
        except (TypeError, ValueError) as exc:
            raise ValueError("مدة التجربة يجب أن تكون بالدقائق") from exc
        if not 1 <= trial_minutes <= 1440:
            raise ValueError("مدة التجربة يجب أن تكون بين دقيقة و24 ساعة")
    if protocol == "ssh":
        password = str(body.get("password", ""))
        if len(password) < 8:
            raise ValueError("كلمة مرور SSH يجب أن تكون 8 أحرف على الأقل")
        result = {"password": services.ssh_add(username, days, trial=trial, trial_minutes=trial_minutes,
                                                password=password, max_ips=int(body.get("max_ips", 1)))}
    elif protocol == "udp":
        udp_add = services.udp_add
        if "trial_minutes" in inspect.signature(udp_add).parameters:
            password = udp_add(username, days, trial=trial, trial_minutes=trial_minutes)
        else:
            password = udp_add(username, days, trial=trial)
            if trial:
                expiry = services.expiry_timestamp(days, trial_minutes=trial_minutes)
                expiry_day = dt.date.fromisoformat(expiry[:10])
                linux_expiry = (expiry_day if len(expiry) == 10 else expiry_day + dt.timedelta(days=1)).isoformat()
                try:
                    services._run(["chage", "-E", linux_expiry, username])
                    data = services.state()
                    data["accounts"][username]["expires_at"] = expiry
                    services._atomic(services.STATE, json.dumps(data, indent=2) + "\n")
                except Exception:
                    services._run(["userdel", username])
                    data = services.state()
                    data.get("accounts", {}).pop(username, None)
                    services._atomic(services.STATE, json.dumps(data, indent=2) + "\n")
                    raise
        result = {"password": password}
    elif protocol in {"vless", "vmess", "trojan", "shadowsocks"}:
        result = {"credential": services.xray_add(protocol, username, days, trial=trial, trial_minutes=trial_minutes)}
    elif protocol == "openvpn":
        import openvpn_manager
        result = openvpn_manager.add_account(username, days, trial=trial, trial_minutes=trial_minutes)
    elif protocol == "wireguard":
        import wireguard_manager
        configs = sorted(Path("/etc/wireguard").glob("*.conf"))
        if not configs:
            raise RuntimeError("لا توجد واجهة WireGuard مهيأة")
        domain = services.state().get("domain", "")
        port = 51820
        result = {"profile": str(wireguard_manager.add_peer(configs[0].stem, username, f"{domain}:{port}",
                                                            days=days, trial=trial, trial_minutes=trial_minutes))}
    else:
        import dnstt_manager
        profile, dns_records = dnstt_manager.add_account(username, days=days, trial=trial, trial_minutes=trial_minutes)
        result = {"profile": str(profile), "dns_records": dns_records}
    _audit("إنشاء حساب", protocol=protocol, username=username)
    _invalidate()
    return {"ok": True, "account": _account_detail(protocol, username), "created": result}


def _set_account_enabled(protocol: str, username: str, enabled: bool) -> None:
    services, _ = _modules()
    if enabled:
        account = services.state().get("accounts", {}).get(username, {})
        expiry = str(account.get("expires_at", "")) if isinstance(account, dict) else ""
        if expiry and services.expiry_reached(expiry):
            raise ValueError("لا يمكن تفعيل حساب منتهي الصلاحية؛ جدّد الحساب أولًا")
    if protocol == "ssh":
        if hasattr(services, "ssh_set_enabled"):
            services.ssh_set_enabled(username, enabled)
            return
        if username not in services.ssh_list():
            raise ValueError("Managed SSH account not found")
        return _set_linux_account_enabled(services, username, enabled, terminate_sessions=True)
    elif protocol == "udp":
        if hasattr(services, "udp_set_enabled"):
            services.udp_set_enabled(username, enabled)
            return
        if username not in services.udp_list():
            raise ValueError("Managed UDP-Custom account not found")
        return _set_linux_account_enabled(services, username, enabled, terminate_sessions=False)
    elif protocol in {"vless", "vmess", "trojan", "shadowsocks"}:
        if hasattr(services, "xray_set_enabled"):
            services.xray_set_enabled(protocol, username, enabled)
            return
        data = services.state()
        account = data.get("accounts", {}).get(username)
        if not isinstance(account, dict) or str(account.get("protocol", "")).casefold() != protocol:
            raise ValueError("Managed Xray account not found")
        if bool(account.get("disabled")) == (not enabled):
            return
        expiry = str(account.get("expires_at", ""))
        if enabled and (not expiry or services.expiry_reached(expiry)):
            raise ValueError("لا يمكن تفعيل حساب منتهي الصلاحية؛ جدّد الحساب أولًا")
        config = services.get_xray_config()
        if enabled:
            client = services._xray_client(protocol, username, str(account.get("credential", "")))
            for inbound in services._managed_protocol_inbounds(protocol, [client]):
                existing = next((item for item in config.get("inbounds", []) if item.get("tag") == inbound["tag"]), None)
                if existing is None:
                    config.setdefault("inbounds", []).append(inbound)
                else:
                    clients = existing.setdefault("settings", {}).setdefault("clients", [])
                    existing["settings"]["clients"] = services._upsert_xray_client(clients, client)
        else:
            managed_tags = services._managed_tags(protocol)
            for inbound in config.get("inbounds", []):
                if inbound.get("tag") in managed_tags:
                    inbound.setdefault("settings", {})["clients"] = [
                        item for item in inbound.get("settings", {}).get("clients", []) if item.get("email") != username]
        services._write_xray(config)
        account["disabled"] = not enabled
        services._atomic(services.STATE, json.dumps(data, indent=2) + "\n")
        services._invalidate_xray_online_cache()
        return
    else:
        raise ValueError("الإيقاف المؤقت متاح حاليًا لحسابات SSH وXray وUDP Custom فقط")


def _set_linux_account_enabled(services, username: str, enabled: bool, *, terminate_sessions: bool) -> None:
    data = services.state()
    account = data.get("accounts", {}).get(username)
    if not isinstance(account, dict):
        raise ValueError("بيانات الحساب غير موجودة")
    if bool(account.get("disabled")) == (not enabled):
        return
    expiry = str(account.get("expires_at", ""))
    if enabled and (not expiry or services.expiry_reached(expiry)):
        raise ValueError("لا يمكن تفعيل حساب منتهي الصلاحية؛ جدّد الحساب أولًا")
    if enabled:
        expiry_day = dt.date.fromisoformat(expiry[:10])
        linux_expiry = (expiry_day if len(expiry) == 10 else expiry_day + dt.timedelta(days=1)).isoformat()
        services._run(["chage", "-E", linux_expiry, username])
        services._run(["passwd", "-u", username])
    else:
        services._run(["passwd", "-l", username])
        services._run(["chage", "-E", "1970-01-02", username])
        if terminate_sessions:
            subprocess.run(["pkill", "-KILL", "-u", username], capture_output=True, check=False)
    account["disabled"] = not enabled
    services._atomic(services.STATE, json.dumps(data, indent=2) + "\n")


def _renew_account(protocol: str, username: str, days: int) -> None:
    services, _ = _modules()
    if not 1 <= int(days) <= 3650:
        raise ValueError("المدة يجب أن تكون بين يوم واحد و3650 يومًا")
    if protocol == "ssh":
        services.ssh_renew(username, days)
    elif protocol == "udp":
        services.udp_renew(username, days)
    elif protocol in {"vless", "vmess", "trojan", "shadowsocks"}:
        services.xray_renew(protocol, username, days)
    elif protocol == "openvpn":
        import openvpn_manager
        openvpn_manager.renew_account(username, days)
    elif protocol == "wireguard":
        import wireguard_manager
        wireguard_manager.renew_peer(username, days)
    elif protocol == "dnstt":
        import dnstt_manager
        dnstt_manager.renew_account(username, days)
    else:
        raise ValueError("البروتوكول غير مدعوم")


def _delete_account(protocol: str, username: str) -> None:
    services, _ = _modules()
    if protocol == "ssh":
        services.ssh_remove(username)
    elif protocol == "udp":
        services.udp_remove(username)
    elif protocol in {"vless", "vmess", "trojan", "shadowsocks"}:
        services.xray_remove(protocol, username)
    elif protocol == "openvpn":
        import openvpn_manager
        openvpn_manager.delete_account(username)
    elif protocol == "wireguard":
        import wireguard_manager
        record = wireguard_manager.list_peers().get(username)
        if not record:
            raise ValueError("الحساب غير موجود")
        wireguard_manager.remove_peer(record.get("interface", "wg0"), username)
    elif protocol == "dnstt":
        import dnstt_manager
        dnstt_manager.remove_account(username)
    else:
        raise ValueError("البروتوكول غير مدعوم")


def _change_password(username: str, password: str) -> str:
    if len(password) < 8:
        raise ValueError("كلمة المرور يجب أن تكون 8 أحرف على الأقل")
    services, _ = _modules()
    return services.ssh_reset_password(username)


def _invalidate() -> None:
    global _overview_cache, _account_cache
    with _accounts_lock:
        _account_cache = None
    with _cache_lock:
        _overview_cache = None


class DashboardHandler(BaseHTTPRequestHandler):
    server_version = "KEN-NET-Dashboard"
    sys_version = ""

    def log_message(self, fmt, *args):
        # Avoid one journal write per successful poll, and never log query text.
        status = 0
        try:
            status = int(args[1]) if len(args) > 1 else 0
        except (TypeError, ValueError):
            pass
        if status < 400:
            return
        request_line = str(args[0]) if args else "request failed"
        parts = request_line.split()
        path = urlparse(parts[1]).path if len(parts) > 1 else "-"
        sys.stderr.write("%s - HTTP %s %s\n" % (self.log_date_time_string(), status, path))

    def _headers(self, status: int = 200, content_type: str = "application/json; charset=utf-8", length: int = 0,
                 cache_control: str = "no-store"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.end_headers()

    def _send(self, value: object, status: int = 200, content_type: str = "application/json; charset=utf-8",
              cache_control: str = "no-store"):
        data = value if isinstance(value, bytes) else _json_bytes(value)
        self._headers(status, content_type, len(data), cache_control)
        if not getattr(self, "_head_only", False):
            self.wfile.write(data)

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("حجم الطلب غير صالح") from exc
        if length < 0 or length > 65536:
            raise ValueError("حجم الطلب أكبر من الحد")
        raw = self.rfile.read(length)
        if not raw:
            return {}
        try:
            value = json.loads(raw)
        except (UnicodeDecodeError, ValueError) as exc:
            raise ValueError("صيغة الطلب غير صحيحة") from exc
        if not isinstance(value, dict):
            raise ValueError("الطلب يجب أن يكون كائنًا")
        return value

    def _session(self) -> dict | None:
        cookie = http.cookies.SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
            token = cookie[SESSION_COOKIE].value
        except (KeyError, http.cookies.CookieError):
            return None
        with _auth_lock:
            session = _sessions.get(token)
            if not session or float(session["expires"]) < time.time():
                _sessions.pop(token, None)
                return None
            session["expires"] = time.time() + SESSION_TTL
            return session

    def _require_auth(self, mutation: bool = False) -> dict | None:
        session = self._session()
        if session is None:
            self._send({"error": "انتهت الجلسة، سجل الدخول من جديد"}, HTTPStatus.UNAUTHORIZED)
            return None
        if mutation:
            csrf = self.headers.get("X-CSRF-Token", "")
            if not hmac.compare_digest(csrf, str(session["csrf"])):
                self._send({"error": "رمز حماية الطلب غير صالح"}, HTTPStatus.FORBIDDEN)
                return None
            origin = self.headers.get("Origin", "")
            host = self.headers.get("Host", "")
            proto = self.headers.get("X-Forwarded-Proto", "https")
            try:
                parsed = urlparse(origin)
                if origin and (parsed.netloc.casefold() != host.casefold() or (parsed.scheme != "https" and host not in {"localhost", "127.0.0.1"}) or proto != "https"):
                    self._send({"error": "مصدر الطلب مرفوض"}, HTTPStatus.FORBIDDEN)
                    return None
            except ValueError:
                self._send({"error": "مصدر الطلب غير صالح"}, HTTPStatus.FORBIDDEN)
                return None
        return session

    def setup(self):
        super().setup()
        self.request.settimeout(10)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/healthz":
            healthy = DATA_DIR.is_dir() and os.access(DATA_DIR, os.W_OK)
            self._send({"status": "ok" if healthy else "degraded"},
                       HTTPStatus.OK if healthy else HTTPStatus.SERVICE_UNAVAILABLE,
                       cache_control="no-store")
            return
        if path.startswith("/api/"):
            session = self._require_auth()
            if session is None:
                return
            try:
                if path == "/api/session":
                    self._send({"authenticated": True, "csrf": session["csrf"]})
                elif path == "/api/overview":
                    self._send(_overview())
                elif path == "/api/live":
                    self._send(_live_metrics())
                elif path == "/api/accounts":
                    params = parse_qs(urlparse(self.path).query)
                    accounts = _all_accounts()
                    result = _account_page(accounts, params)
                    result["protocols"] = PROTOCOL_LABELS
                    self._send(result)
                elif path.startswith("/api/accounts/"):
                    parts = [unquote(x) for x in path.split("/")[3:]]
                    if len(parts) != 2:
                        raise ValueError("مسار الحساب غير صالح")
                    self._send(_account_detail(parts[0], parts[1]))
                elif path == "/api/metrics":
                    params = parse_qs(urlparse(self.path).query)
                    range_name = params.get("range", ["24h"])[0]
                    online_range = params.get("online_range", ["24h"])[0]
                    self._send(_metrics(range_name, online_range))
                elif path == "/api/events":
                    self._send({"events": list(reversed(_read_events()))[:100]})
                elif path == "/api/settings":
                    self._send(_settings())
                elif path.startswith("/api/settings/jobs/"):
                    job_id = unquote(path.rsplit("/", 1)[-1])
                    with _settings_jobs_lock:
                        job = _settings_jobs.get(job_id)
                    if not job:
                        self._send({"error": "عملية الإعداد غير موجودة"}, HTTPStatus.NOT_FOUND)
                    else:
                        self._send(dict(job))
                else:
                    self._send({"error": "المسار غير موجود"}, HTTPStatus.NOT_FOUND)
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
                self._send({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return
        if path in {"/", "/index.html"}:
            asset = STATIC / "index.html"
        elif path in {
            "/app.js", "/i18n.js", "/styles.css", "/royal-theme.css",
            "/welcome-banner-depth.css", "/resources-card.css", "/connections-chart.css", "/login-premium.css", "/welcome-banner-reference.webp",
            "/logo.svg", "/ken-net-logo.png", "/ken-net-symbol.webp", "/world-map.svg",
            "/sidebar-royal.css", "/sidebar-brand.webp", "/sidebar-icon-home.png",
            "/sidebar-icon-accounts.png", "/sidebar-icon-vpn-settings.png",
            "/sidebar-system-shield.png", "/sidebar-online-indicator.png", "/sidebar-vip-crown.png",
        }:
            asset = STATIC / path.lstrip("/")
        else:
            self._send(b"Not found", HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8")
            return
        if not asset.is_file():
            self._send(b"Dashboard assets are missing", HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8")
            return
        content_type = mimetypes.guess_type(asset.name)[0] or ("image/webp" if asset.suffix.casefold() == ".webp" else "application/octet-stream")
        self._send(asset.read_bytes(), content_type=content_type,
                   cache_control="no-store" if asset.name == "index.html" else "public, max-age=3600, stale-while-revalidate=86400")

    def do_HEAD(self):
        """Return GET metadata without a body for probes and asset validation."""
        self._head_only = True
        self.do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            body = self._body()
        except ValueError as exc:
            self._send({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return
        if path == "/api/login":
            self._login(body)
            return
        session = self._require_auth(mutation=True)
        if session is None:
            return
        try:
            if path == "/api/accounts":
                self._send(_create_account(body), HTTPStatus.CREATED)
            elif path == "/api/logout":
                cookie = http.cookies.SimpleCookie()
                try:
                    cookie.load(self.headers.get("Cookie", ""))
                    token = cookie[SESSION_COOKIE].value
                except (KeyError, http.cookies.CookieError):
                    token = ""
                with _auth_lock:
                    _sessions.pop(token, None)
                response = _json_bytes({"ok": True})
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(response)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Set-Cookie", f"{SESSION_COOKIE}=; Path=/dashboard/; HttpOnly; SameSite=Strict; Max-Age=0" + ("; Secure" if COOKIE_SECURE else ""))
                self.end_headers()
                self.wfile.write(response)
            elif path.startswith("/api/accounts/") and path.endswith("/status"):
                proto, username = [unquote(x) for x in path.split("/")[3:5]]
                if proto not in PROTOCOLS or not NAME_RE.fullmatch(username) or not isinstance(body.get("enabled"), bool):
                    raise ValueError("طلب حالة الحساب غير صالح")
                _set_account_enabled(proto, username, body["enabled"])
                _audit("تفعيل حساب" if body["enabled"] else "إيقاف حساب", protocol=proto, username=username)
                _invalidate()
                self._send({"ok": True, "account": _account_detail(proto, username)})
            elif path.startswith("/api/accounts/") and path.endswith("/renew"):
                proto, username = [unquote(x) for x in path.split("/")[3:5]]
                if proto not in PROTOCOLS or not NAME_RE.fullmatch(username):
                    raise ValueError("الحساب غير صالح")
                _renew_account(proto, username, int(body.get("days", 30)))
                _audit("تجديد حساب", protocol=proto, username=username)
                _invalidate()
                self._send({"ok": True, "account": _account_detail(proto, username)})
            elif path.startswith("/api/accounts/") and path.endswith("/password"):
                proto, username = [unquote(x) for x in path.split("/")[3:5]]
                if proto != "ssh" or not NAME_RE.fullmatch(username):
                    raise ValueError("تغيير كلمة المرور متاح لحسابات SSH فقط")
                password = _modules()[0].ssh_reset_password(username)
                _audit("تغيير كلمة مرور", protocol=proto, username=username)
                self._send({"ok": True, "password": password})
            elif path == "/api/services/restart":
                unit = str(body.get("unit", ""))
                allowed = {x["unit"] for x in _overview()["services"]}
                if unit not in allowed or body.get("confirm") is not True:
                    raise ValueError("تأكيد أو خدمة غير صالحة")
                subprocess.run(["systemctl", "restart", unit], check=True, timeout=30, capture_output=True, text=True)
                _audit("إعادة تشغيل خدمة", username=unit)
                _invalidate()
                self._send({"ok": True})
            elif path == "/api/server/reboot":
                if body.get("confirm") is not True:
                    raise ValueError("تأكيد إعادة تشغيل الخادم مطلوب")
                subprocess.run(["systemd-run", "--unit=kennet-dashboard-reboot", "--collect",
                                "--on-active=5s", "/usr/bin/systemctl", "reboot"],
                               check=True, timeout=15, capture_output=True, text=True)
                _audit("إعادة تشغيل الخادم")
                self._send({"ok": True, "scheduled_in_seconds": 5})
            elif path == "/api/services/restart-managed":
                if body.get("confirm") is not True:
                    raise ValueError("تأكيد إعادة تشغيل الخدمات مطلوب")
                import settings_manager
                active = []
                for unit in settings_manager.RESTART_UNITS:
                    result = subprocess.run(["systemctl", "is-active", "--quiet", unit],
                                            capture_output=True, check=False, timeout=5)
                    if result.returncode == 0:
                        active.append(unit)
                if not active:
                    _audit("إعادة تشغيل الخدمات المدارة", result="no-active-services")
                    self._send({"ok": True, "job_id": None, "scheduled": [], "scheduled_in_seconds": 0})
                    return
                job_id = secrets.token_urlsafe(18)
                job = {"job_id": job_id, "status": "scheduled", "scheduled": active,
                       "restarted": [], "failures": [],
                       "started_at": dt.datetime.now(dt.timezone.utc).isoformat()}
                with _settings_jobs_lock:
                    _settings_jobs[job_id] = job
                    for old_id, old_job in list(_settings_jobs.items()):
                        if old_id != job_id and old_job.get("status") not in {"scheduled", "running"}:
                            _settings_jobs.pop(old_id, None)
                threading.Thread(target=_run_managed_restart_job, args=(job_id, active), daemon=True,
                                 name="kennet-managed-services-restart").start()
                _audit("جدولة إعادة تشغيل الخدمات المدارة", username=", ".join(active[:8]), result="scheduled")
                _invalidate()
                self._send({"ok": True, "job_id": job_id, "scheduled": active, "scheduled_in_seconds": 5})
            elif path == "/api/settings/daily-reboot":
                enabled = body.get("enabled")
                if not isinstance(enabled, bool):
                    raise ValueError("حالة الجدولة غير صالحة")
                scheduled = str(body.get("time", ""))
                if enabled and not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", scheduled):
                    raise ValueError("أدخل الوقت بصيغة 24 ساعة مثل 03:30")
                _configure_daily_reboot(enabled, scheduled)
                _audit("تحديث إعادة التشغيل اليومية", username=scheduled if enabled else "disabled")
                self._send({"ok": True, "daily_reboot": _daily_reboot_state()})
            elif path == "/api/settings/ssh-banner":
                import settings_manager
                message = body.get("message")
                if not isinstance(message, str):
                    raise ValueError("نص رسالة SSH غير صالح")
                if len(message.encode("utf-8")) > settings_manager.MAX_SSH_BANNER_BYTES:
                    raise ValueError(f"الحد الأقصى لطول الرسالة هو {settings_manager.MAX_SSH_BANNER_BYTES // 1024} كيلوبايت")
                if any((ord(char) < 0x20 and char not in "\n\t") or ord(char) == 0x7F for char in message):
                    raise ValueError("تحتوي الرسالة على محارف تحكم غير مسموح بها")
                settings_manager._set_ssh_login_banner(message)
                _audit("تعديل رسالة SSH")
                self._send({"ok": True})
            elif path == "/api/settings/domain":
                domain = str(body.get("domain", "")).strip().lower().rstrip(".")
                services, _ = _modules()
                if not services.DOMAIN_RE.fullmatch(domain):
                    raise ValueError("أدخل نطاقًا كاملاً صالحًا مثل vpn.example.com")
                job_id = secrets.token_urlsafe(18)
                job = {"job_id": job_id, "status": "running", "domain": domain,
                       "started_at": dt.datetime.now(dt.timezone.utc).isoformat()}
                with _settings_jobs_lock:
                    _settings_jobs[job_id] = job
                    for old_id, old_job in list(_settings_jobs.items()):
                        if old_id != job_id and old_job.get("status") != "running":
                            _settings_jobs.pop(old_id, None)
                threading.Thread(target=_run_domain_job, args=(job_id, domain), daemon=True,
                                 name="kennet-domain-setup").start()
                self._send({"ok": True, "job_id": job_id})
            else:
                self._send({"error": "المسار غير موجود"}, HTTPStatus.NOT_FOUND)
        except (OSError, RuntimeError, ValueError, TypeError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            self._send({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    def _login(self, body: dict) -> None:
        peer = self.client_address[0]
        if peer in {"127.0.0.1", "::1"}:
            forwarded_ip = self.headers.get("X-Real-IP", "")
            if re.fullmatch(r"[0-9A-Fa-f:.]{3,45}", forwarded_ip):
                peer = forwarded_ip
        now = time.time()
        with _auth_lock:
            attempts = [t for t in _login_attempts.get(peer, []) if now - t < 900]
            _login_attempts[peer] = attempts
            if len(attempts) >= 5:
                self._send({"error": "محاولات كثيرة. انتظر 15 دقيقة ثم أعد المحاولة"}, HTTPStatus.TOO_MANY_REQUESTS)
                return
        password = str(body.get("password", ""))
        if not _verify_password(password):
            with _auth_lock:
                _login_attempts.setdefault(peer, []).append(now)
            _audit("محاولة دخول", result="رفض")
            self._send({"error": "كلمة المرور غير صحيحة"}, HTTPStatus.UNAUTHORIZED)
            return
        token, csrf = secrets.token_urlsafe(40), secrets.token_urlsafe(32)
        with _auth_lock:
            _login_attempts.pop(peer, None)
            _sessions[token] = {"csrf": csrf, "expires": now + SESSION_TTL}
        _audit("تسجيل دخول")
        response = _json_bytes({"ok": True})
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Set-Cookie", f"{SESSION_COOKIE}={token}; Path=/dashboard/; HttpOnly; SameSite=Strict; Max-Age={SESSION_TTL}" + ("; Secure" if COOKIE_SECURE else ""))
        self.end_headers()
        self.wfile.write(response)

    def do_DELETE(self):
        if self._require_auth(mutation=True) is None:
            return
        path = urlparse(self.path).path
        try:
            parts = [unquote(x) for x in path.split("/")[3:]]
            if len(parts) != 2 or parts[0] not in PROTOCOLS or not NAME_RE.fullmatch(parts[1]):
                raise ValueError("الحساب غير صالح")
            _delete_account(*parts)
            _audit("حذف حساب", protocol=parts[0], username=parts[1])
            _invalidate()
            self._send({"ok": True})
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            self._send({"error": str(exc)}, HTTPStatus.BAD_REQUEST)


def _settings() -> dict:
    services, panel = _modules()
    import settings_manager
    state = services.state()
    uptime_seconds = 0
    try:
        uptime_seconds = int(float(Path("/proc/uptime").read_text(encoding="ascii").split()[0]))
    except (OSError, ValueError, IndexError):
        pass
    try:
        ssh_banner = settings_manager.SSH_BANNER.read_text(encoding="utf-8")
    except OSError:
        ssh_banner = ""
    return {"domain": state.get("domain", ""), "version": _installed_version(), "system": _system_info(state, _sample_metrics(), panel._system_metrics()[0], uptime_seconds),
            "services": [{"unit": unit, "name": _service_label(unit), "status": _service_state(unit)} for unit in SYSTEM_SERVICES],
            "service_restart_supported": True, "ssh_banner": ssh_banner,
            "daily_reboot": _daily_reboot_state()}


def _daily_reboot_state() -> dict[str, str | bool]:
    import settings_manager
    timer_path = settings_manager.AUTO_REBOOT_TIMER
    zone = settings_manager._server_timezone()
    scheduled = ""
    if timer_path.is_file():
        try:
            match = re.search(r"(?m)^OnCalendar=\*-\*-\* (\d{2}:\d{2}):\d{2}(?: ([^\s]+))?$",
                              timer_path.read_text(encoding="utf-8"))
            if match:
                scheduled = match.group(1)
                zone = match.group(2) or zone
        except OSError:
            pass
    active = subprocess.run(["systemctl", "is-active", "--quiet", "kennet-auto-reboot.timer"],
                            capture_output=True, check=False, timeout=5).returncode == 0
    return {"enabled": active, "time": scheduled, "timezone": zone}


def _configure_daily_reboot(enabled: bool, scheduled: str = "") -> None:
    import settings_manager
    service_path = settings_manager.AUTO_REBOOT_SERVICE
    timer_path = settings_manager.AUTO_REBOOT_TIMER
    if enabled:
        zone = settings_manager._server_timezone()
        service = ("[Unit]\nDescription=Daily scheduled KEN-NET VPS reboot\nDefaultDependencies=yes\n\n"
                   "[Service]\nType=oneshot\nExecStart=/usr/bin/systemctl reboot\n")
        timer = ("[Unit]\nDescription=Daily KEN-NET VPS reboot schedule\n\n[Timer]\n"
                 f"OnCalendar=*-*-* {scheduled}:00 {zone}\nAccuracySec=1s\nRandomizedDelaySec=0\n"
                 "Persistent=false\nUnit=kennet-auto-reboot.service\n\n[Install]\nWantedBy=timers.target\n")
        previous = {service_path: service_path.read_text(encoding="utf-8") if service_path.exists() else None,
                    timer_path: timer_path.read_text(encoding="utf-8") if timer_path.exists() else None}
        try:
            settings_manager._atomic_text(service_path, service)
            settings_manager._atomic_text(timer_path, timer)
            subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=15, capture_output=True, text=True)
            subprocess.run(["systemctl", "enable", "--now", "kennet-auto-reboot.timer"],
                           check=True, timeout=20, capture_output=True, text=True)
        except (OSError, subprocess.SubprocessError) as exc:
            for path, content in previous.items():
                if content is None:
                    path.unlink(missing_ok=True)
                else:
                    settings_manager._atomic_text(path, content)
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, check=False)
            raise RuntimeError(f"تعذر تفعيل الجدولة؛ أُعيدت الملفات السابقة: {exc}") from exc
        return
    if service_path.exists() or timer_path.exists():
        result = subprocess.run(["systemctl", "disable", "--now", "kennet-auto-reboot.timer"],
                                capture_output=True, text=True, check=False, timeout=20)
        if result.returncode:
            raise RuntimeError((result.stderr or result.stdout or "تعذر إيقاف جدول إعادة التشغيل").strip())
        timer_path.unlink(missing_ok=True)
        service_path.unlink(missing_ok=True)
        subprocess.run(["systemctl", "daemon-reload"], check=True, timeout=15, capture_output=True, text=True)


def _run_domain_job(job_id: str, domain: str) -> None:
    try:
        import bootstrap_manager
        services, _ = _modules()
        public_ip = bootstrap_manager._public_ipv4()
        bootstrap_manager._set_domain_after_dns_check(domain, public_ip, services)
        _audit("تغيير نطاق الخادم", username=domain)
        _invalidate()
        result: dict[str, object] = {"job_id": job_id, "status": "complete", "domain": domain}
    except Exception as exc:
        result = {"job_id": job_id, "status": "failed", "domain": domain, "error": str(exc)[:500]}
    with _settings_jobs_lock:
        _settings_jobs[job_id] = result


def _run_managed_restart_job(job_id: str, units: list[str]) -> None:
    time.sleep(5)
    with _settings_jobs_lock:
        current = dict(_settings_jobs.get(job_id, {}))
        current["status"] = "running"
        _settings_jobs[job_id] = current
    restarted: list[str] = []
    failures: list[dict[str, str]] = []
    for unit in units:
        try:
            subprocess.run(["systemctl", "restart", unit], check=True, timeout=45,
                           capture_output=True, text=True)
            restarted.append(unit)
        except subprocess.CalledProcessError as exc:
            failures.append({"unit": unit, "error": (exc.stderr or exc.stdout or str(exc)).strip()[:300]})
        except (OSError, subprocess.SubprocessError) as exc:
            failures.append({"unit": unit, "error": str(exc)[:300]})
        with _settings_jobs_lock:
            current = dict(_settings_jobs.get(job_id, {}))
            current.update({"status": "running", "restarted": list(restarted), "failures": list(failures)})
            _settings_jobs[job_id] = current
    status = "partial" if failures else "complete"
    _audit("إعادة تشغيل الخدمات المدارة", username=", ".join(restarted[:8]),
           result="partial" if failures else "success")
    with _settings_jobs_lock:
        current = dict(_settings_jobs.get(job_id, {}))
        current.update({"status": status, "restarted": restarted, "failures": failures,
                        "completed_at": dt.datetime.now(dt.timezone.utc).isoformat()})
        _settings_jobs[job_id] = current


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Keep a burst of clients from creating unbounded Python worker threads."""
    daemon_threads = True
    request_queue_size = 256

    def __init__(self, server_address, request_handler, max_workers: int = 64):
        self.request_slots = threading.BoundedSemaphore(max(8, min(512, int(max_workers))))
        super().__init__(server_address, request_handler)

    def process_request(self, request, client_address):
        if not self.request_slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nRetry-After: 2\r\nContent-Length: 0\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.request_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.request_slots.release()


def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    start_metrics()
    max_workers = int(os.environ.get("KENNET_WEB_MAX_WORKERS", "64"))
    server = BoundedThreadingHTTPServer((host, port), DashboardHandler, max_workers=max_workers)
    server.serve_forever(poll_interval=0.5)


def setup_cli() -> int:
    if os.geteuid() != 0:
        print("Run the dashboard setup as root.", file=sys.stderr)
        return 1
    print("Set up the KEN-NET Web Dashboard administrator password.")
    print("Use a unique password between 14 and 256 characters.")
    import getpass
    first = getpass.getpass("Administrator password: ")
    second = getpass.getpass("Confirm administrator password: ")
    if first != second:
        print("The passwords do not match.", file=sys.stderr)
        return 1
    try:
        configure_password(first)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Administrator credentials saved to {CONFIG_PATH} with restricted permissions.")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["setup"]:
        raise SystemExit(setup_cli())
    serve(os.environ.get("KENNET_WEB_HOST", "127.0.0.1"), int(os.environ.get("KENNET_WEB_PORT", "8765")))
