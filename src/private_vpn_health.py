"""Read-only private VPN, Docker, Cowrie SSH, and ingestion freshness diagnostics.

Intended for operator CLI inspection only; never mounted into the web API
and never given Docker socket access from the dashboard/API process.
Distinguishes: healthy, offline, unavailable, unverified.
"""

from __future__ import annotations

import argparse
from contextlib import closing
import ipaddress
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
from threading import Lock
import time
from typing import Any, Callable, Dict, Optional
import urllib.request
import urllib.error


DEFAULT_COWRIE_CONTAINER = "intelligent-honeypot"
DEFAULT_SSH_HOST = "127.0.0.1"
DEFAULT_SSH_PORT = 2222
DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434/api/tags"


def _run_cmd(cmd: list[str], timeout: float = 4.0) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except FileNotFoundError:
        return 127, "", "command_not_found"
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except OSError as exc:
        return 1, "", str(exc)


def check_docker_availability(runner: Callable[..., tuple[int, str, str]] = _run_cmd) -> Dict[str, Any]:
    rc, out, err = runner(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=4.0)
    if rc == 127:
        return {"state": "unavailable", "detail": "Docker CLI not installed"}
    if rc != 0 or not out:
        return {"state": "offline", "detail": err or "Docker daemon unreachable"}
    return {"state": "healthy", "server_version": out}


def check_cowrie_container(
    container_name: str = DEFAULT_COWRIE_CONTAINER,
    runner: Callable[..., tuple[int, str, str]] = _run_cmd,
) -> Dict[str, Any]:
    rc, out, err = runner(
        ["docker", "inspect", container_name, "--format", "{{.State.Status}}|{{json .HostConfig.PortBindings}}"],
        timeout=4.0,
    )
    if rc == 127:
        return {"state": "unavailable", "detail": "Docker CLI not installed"}
    if rc != 0 or "|" not in out:
        return {"state": "offline", "detail": err or f"Container {container_name} not found"}
    status_str, bindings_raw = out.split("|", 1)
    try:
        bindings = json.loads(bindings_raw)
    except ValueError:
        bindings = {}
    loopback_only = False
    if isinstance(bindings, dict):
        tcp2222 = bindings.get("2222/tcp") or []
        loopback_only = bool(tcp2222) and all(
            isinstance(b, dict) and b.get("HostIp") == "127.0.0.1" for b in tcp2222
        )
    state = "healthy" if status_str.strip() == "running" else "offline"
    return {
        "state": state,
        "container_status": status_str.strip(),
        "loopback_only_2222": loopback_only,
    }


def check_ssh_listener(host: str = DEFAULT_SSH_HOST, port: int = DEFAULT_SSH_PORT, timeout: float = 2.5) -> Dict[str, Any]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = sock.recv(128).decode("utf-8", errors="replace").strip()
            if banner.startswith("SSH-"):
                return {"state": "healthy", "banner": banner}
            return {"state": "unverified", "detail": "Port open without SSH banner"}
    except OSError:
        return {"state": "offline", "detail": f"{host}:{port} unreachable"}


def check_tailscale_vpn(runner: Callable[..., tuple[int, str, str]] = _run_cmd) -> Dict[str, Any]:
    rc, out, err = runner(["tailscale", "status", "--json"], timeout=4.0)
    if rc == 127:
        return {"state": "unavailable", "detail": "Tailscale CLI not installed"}
    if rc != 0 or not out:
        return {"state": "offline", "detail": err or "Tailscale daemon unreachable"}
    try:
        data = json.loads(out)
    except ValueError:
        return {"state": "unverified", "detail": "Invalid tailscale status JSON"}
    backend = data.get("BackendState", "Unknown")
    ips = (data.get("Self") or {}).get("TailscaleIPs") or []
    if backend == "Running" and ips:
        return {"state": "healthy", "backend_state": backend, "tailscale_ips": ips}
    return {"state": "offline", "backend_state": backend, "tailscale_ips": ips}


def check_private_forwarding(runner: Callable[..., tuple[int, str, str]] = _run_cmd) -> Dict[str, Any]:
    rc, out, err = runner(["tailscale", "serve", "status"], timeout=4.0)
    if rc == 127:
        return {"state": "unavailable", "detail": "Tailscale CLI not installed"}
    if rc != 0:
        return {"state": "offline", "detail": err or "Tailscale Serve unavailable"}
    has_2222 = "2222" in out and "127.0.0.1:2222" in out
    has_funnel = "Funnel on" in out or "(public)" in out.lower()
    exposed_private_ports = [p for p in ("5173", "8001", "11434") if f":{p}" in out]
    if has_funnel or exposed_private_ports:
        return {
            "state": "unverified",
            "detail": "Unexpected public funnel or private port exposure detected",
            "exposed_private_ports": exposed_private_ports,
            "funnel_detected": has_funnel,
        }
    if has_2222:
        return {"state": "healthy", "target": "127.0.0.1:2222", "tailnet_only": True}
    return {"state": "offline", "detail": "TCP 2222 forwarding not configured"}


def check_log_freshness(
    log_path: Path,
    db_path: Optional[Path] = None,
    stale_after_sec: int = 300,
) -> Dict[str, Any]:
    if not log_path.is_file():
        return {"state": "offline", "detail": f"Log missing: {log_path}"}
    stat = log_path.stat()
    age_sec = max(0.0, time.time() - stat.st_mtime)
    result: Dict[str, Any] = {
        "state": "healthy" if age_sec <= stale_after_sec else "unverified",
        "log_bytes": stat.st_size,
        "log_age_seconds": round(age_sec, 1),
    }
    if db_path and db_path.is_file():
        try:
            with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as conn:
                row = conn.execute("SELECT MAX(created_at), COUNT(*) FROM raw_events").fetchone()
                result["db_latest_ingested_at"] = row[0] if row else None
                result["db_event_count"] = int(row[1]) if row else 0
        except sqlite3.Error:
            result["db_latest_ingested_at"] = None
    return result


def check_ollama_status(url: str = DEFAULT_OLLAMA_URL, timeout: float = 1.5) -> Dict[str, Any]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                return {"state": "healthy"}
            return {"state": "unverified", "http_status": resp.status}
    except (urllib.error.URLError, OSError, ValueError):
        return {"state": "offline", "detail": "Local Ollama unreachable"}


def classify_source_ip(src_ip: Optional[str]) -> Dict[str, str]:
    """Distinguish observed proxy/bridge addresses from verified client addresses."""
    if not src_ip:
        return {"address": "", "attribution": "unverified", "note": "No source IP recorded."}
    try:
        ip_obj = ipaddress.ip_address(src_ip.strip())
    except ValueError:
        return {"address": src_ip, "attribution": "unverified", "note": "Invalid IP format."}
    if ip_obj.is_loopback or ip_obj in ipaddress.ip_network("172.16.0.0/12"):
        return {
            "address": str(ip_obj),
            "attribution": "observed_proxy_address",
            "note": (
                "Observed Docker bridge or loopback proxy address. Original Tailscale peer IP "
                "is not preserved without PROXY protocol."
            ),
        }
    return {
        "address": str(ip_obj),
        "attribution": "observed_peer_address",
        "note": "Observed peer address (not independently verified across NAT/proxy).",
    }


def collect_diagnostics(
    *,
    log_path: Path,
    db_path: Optional[Path] = None,
    runner: Callable[..., tuple[int, str, str]] = _run_cmd,
) -> Dict[str, Any]:
    return {
        "docker": check_docker_availability(runner=runner),
        "cowrie_container": check_cowrie_container(runner=runner),
        "ssh_listener": check_ssh_listener(),
        "vpn": check_tailscale_vpn(runner=runner),
        "private_forwarding": check_private_forwarding(runner=runner),
        "log_ingestion": check_log_freshness(log_path, db_path),
        "ollama": check_ollama_status(),
        "source_ip_limitation": (
            "Tailscale Serve TCP 2222 -> 127.0.0.1:2222 -> Docker bridge NATs connections; "
            "Cowrie records the Docker bridge/proxy IP (e.g. 172.19.0.1) as src_ip unless PROXY "
            "protocol is enabled."
        ),
    }


_CACHE_LOCK = Lock()
_CACHE_ENTRY: Dict[str, Any] = {"ts": 0.0, "key": None, "data": None}


def get_cached_network_diagnostics(
    log_path: Path,
    db_path: Optional[Path] = None,
    *,
    ttl_seconds: float = 30.0,
    force_refresh: bool = False,
) -> Dict[str, Any]:
    """Return bounded, cached read-only VPN/forwarding/Ollama/log diagnostics.

    Never touches the Docker socket and never opens active SSH connections to
    port 2222 (avoids generating artificial honeypot telemetry).
    """
    cache_key = (str(log_path), str(db_path) if db_path else "")
    now = time.monotonic()
    with _CACHE_LOCK:
        if (
            not force_refresh
            and _CACHE_ENTRY["data"] is not None
            and _CACHE_ENTRY["key"] == cache_key
            and (now - float(_CACHE_ENTRY["ts"])) < ttl_seconds
        ):
            return _CACHE_ENTRY["data"]

    vpn = check_tailscale_vpn()
    forwarding = check_private_forwarding()
    ollama = check_ollama_status()
    freshness = check_log_freshness(log_path, db_path)
    snapshot = {
        "vpn": vpn,
        "private_forwarding": forwarding,
        "ollama": ollama,
        "log_ingestion": {
            "state": freshness.get("state", "offline"),
            "log_age_seconds": freshness.get("log_age_seconds"),
            "db_latest_ingested_at": freshness.get("db_latest_ingested_at"),
            "db_event_count": freshness.get("db_event_count", 0),
        },
        "source_ip_limitation": (
            "Tailscale Serve TCP 2222 -> 127.0.0.1:2222 -> Docker bridge NATs connections; "
            "Cowrie records the Docker bridge/proxy IP (e.g. 172.19.0.1) as src_ip unless PROXY "
            "protocol is enabled. Unique IPs do not equate to unique people."
        ),
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    with _CACHE_LOCK:
        _CACHE_ENTRY["ts"] = time.monotonic()
        _CACHE_ENTRY["key"] = cache_key
        _CACHE_ENTRY["data"] = snapshot
    return snapshot


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--log-path",
        type=Path,
        default=Path(os.getenv("COWRIE_LOG_PATH", r"D:\Honeypot\honeypot\var\log\cowrie\cowrie.json")),
    )
    parser.add_argument("--db-path", type=Path, default=None)
    args = parser.parse_args()
    report = collect_diagnostics(log_path=args.log_path, db_path=args.db_path)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
