"""Offline, exact IOC matching against sanitized structured Cowrie telemetry.

No DNS queries, URL fetching, shell parsing, or network activity occurs here.
Original detector evidence stays immutable; changing the watchlist triggers a
new scan, not retroactive rewriting or deletion of historical alerts.
"""
from collections import defaultdict
import ipaddress
import json
import re
from urllib.parse import urlsplit, urlunsplit


HASH_RE = re.compile(r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{128})\Z")
DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
DOWNLOAD_EVENTS = {"cowrie.session.file_download", "cowrie.session.file_download.failed",
                   "cowrie.session.file_upload"}
LOGIN_EVENTS = {"cowrie.login.failed", "cowrie.login.success"}


def normalize_indicator(kind, value):
    if not isinstance(value, str) or not value.strip() or len(value) > 2048:
        return None
    value = value.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return None
    try:
        if kind == "ip":
            if "%" in value:  # scoped addresses are not portable IOC identities
                return None
            return str(ipaddress.ip_address(value))
        if kind == "domain":
            domain = value.rstrip(".").encode("idna").decode("ascii").lower()
            if len(domain) > 253 or not all(DOMAIN_LABEL.fullmatch(label) for label in domain.split(".")):
                return None
            # IP addresses are separate indicators, not domain matches.
            if re.fullmatch(r"[0-9.]+", domain):
                return None
            return domain
        if kind == "hash":
            return value.lower() if HASH_RE.fullmatch(value) else None
        if kind == "username":
            return value  # exact, case-sensitive username
        if kind == "url":
            if any(ch.isspace() for ch in value):
                return None
            parsed = urlsplit(value)
            scheme = parsed.scheme.lower()
            if scheme not in ("http", "https", "ftp", "tftp") or not parsed.hostname or parsed.username is not None or parsed.password is not None:
                return None
            host = normalize_indicator("ip", parsed.hostname) or normalize_indicator("domain", parsed.hostname)
            if host is None:
                return None
            port = parsed.port
            if ":" in host:
                host = "[" + host + "]"
            if port is not None and port != {"http": 80, "https": 443, "ftp": 21, "tftp": 69}[scheme]:
                host += ":" + str(port)
            return urlunsplit((scheme, host, parsed.path or "/", parsed.query, ""))
    except (ValueError, UnicodeError):
        return None
    return None


def watchlist_revision(conn):
    row = conn.execute("SELECT value FROM system_state WHERE key='ioc_revision'").fetchone()
    return int(row[0]) if row else 0


def load_watchlist(conn):
    # Legacy entries with unrecognized or invalid formats remain in the registry
    # for review, but are not evaluated as literal substring rules.
    result = defaultdict(list)
    for row in conn.execute("SELECT id,indicator,indicator_type,severity FROM iocs ORDER BY id"):
        key = normalize_indicator(row["indicator_type"], row["indicator"])
        if key is not None:
            result[(row["indicator_type"], key)].append(dict(row))
    return result


def _candidates(event):
    yield "ip", event["source_ip"], "source_ip"
    try:
        payload = json.loads(event["raw_payload"] or "{}")
    except (ValueError, TypeError, RecursionError):
        return
    if not isinstance(payload, dict):
        return
    if event["event_type"] in LOGIN_EVENTS:
        yield "username", payload.get("username"), "username"
    if event["event_type"] in DOWNLOAD_EVENTS:
        url = normalize_indicator("url", payload.get("url"))
        if url:
            yield "url", url, "url"
            yield "domain", urlsplit(url).hostname, "url.host"
        for field in ("shasum", "sha256", "sha1", "md5", "sha512"):
            yield "hash", payload.get(field), field


def evaluate_ioc_matches(conn, session_id, watchlist, revision):
    """Yield one candidate per registry entry/session; first event is evidence."""
    if not watchlist:
        return
    seen = set()
    events = conn.execute("""SELECT id, event_id, event_type, source_ip, timestamp, raw_payload
        FROM raw_events WHERE session_id=? ORDER BY id""", (session_id,))
    for event in events:
        for kind, value, field in _candidates(event):
            normalized = normalize_indicator(kind, value)
            if normalized is None:
                continue
            for entry in watchlist.get((kind, normalized), ()):
                if entry["id"] in seen:
                    continue
                seen.add(entry["id"])
                # Don't copy raw URLs/queries, command text, passwords or payloads.
                yield {"alert_type": "ioc_match", "severity": entry["severity"],
                       "session_id": session_id, "source_ip": event["source_ip"],
                       "timestamp": event["timestamp"], "ioc_id": entry["id"],
                       "details": json.dumps({"rule": "ioc_match", "ioc_id": entry["id"],
                           "indicator_type": kind, "matched_field": field,
                           "event_id": event["event_id"], "raw_event_id": event["id"],
                           "watchlist_revision": revision,
                           "match_type": "normalized_exact", "severity_at_detection": entry["severity"]})}
