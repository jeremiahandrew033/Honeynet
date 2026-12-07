"""Bounded, schema-allowlisted exports of untrusted honeypot telemetry."""

import csv
import io
import json
import unicodedata
from typing import Any, Dict, Iterable, Tuple

MAX_EXPORT_ROWS = 1000
MAX_EXPORT_BYTES = 2 * 1024 * 1024

EXPORT_FIELDS = {
    "attackers": (
        "source_ip", "session_count", "total_login_attempts", "total_commands",
        "total_downloads", "has_malicious", "max_ml_score", "first_seen", "last_seen",
    ),
    "alerts": (
        "id", "alert_type", "severity", "session_id", "source_ip",
        "fingerprint", "details", "timestamp", "created_at",
    ),
    "sessions": (
        "session_id", "sensor", "start_time", "end_time", "source_ip",
        "source_port", "protocol", "status", "duration_sec", "login_attempts",
        "login_successes", "commands_count", "downloads_count",
        "has_suspicious_tool", "has_root_attempt", "has_recon_command",
        "predicted_label", "ml_score", "ml_review_required", "ml_review_reasons", "updated_at",
    ),
}


class ExportTooLarge(ValueError):
    """Export exceeds the configured row or byte budget."""


def spreadsheet_safe(value: Any) -> Any:
    """Neutralize formula-like text, without changing genuine numeric values.

    Ignore leading whitespace and control/format characters when checking
    formula prefixes; normalize compatibility characters for detection only.
    CSV escaping and quoting are handled separately by csv.writer.
    This is defense in depth, not a guarantee for every spreadsheet importer.
    JSON is preferable for lossless machine-readable exports.
    """
    if not isinstance(value, str) or not value:
        return value
    normalized = unicodedata.normalize("NFKC", value)
    first = next(
        (ch for ch in normalized if not ch.isspace() and
         unicodedata.category(ch) not in {"Cc", "Cf"}),
        "",
    )
    if first in ("=", "+", "-", "@") or value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


def serialize_export(
    entity: str, rows: Iterable[Dict[str, Any]], format: str,
    *, max_bytes: int = MAX_EXPORT_BYTES,
) -> Tuple[bytes, str]:
    """Return one complete export or reject it without returning partial data."""
    fields = EXPORT_FIELDS[entity]
    output = io.BytesIO()

    def append(text: str) -> None:
        encoded = text.encode("utf-8")
        if output.tell() + len(encoded) > max_bytes:
            raise ExportTooLarge("Export exceeds the byte budget.")
        output.write(encoded)

    if format == "csv":
        def csv_line(values: Iterable[Any]) -> str:
            buffer = io.StringIO(newline="")
            csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator="\r\n").writerow(values)
            return buffer.getvalue()

        append(csv_line(fields))
        media_type = "text/csv"
    elif format == "json":
        append("[")
        media_type = "application/json"
    else:
        raise ValueError("Unsupported export format.")

    for index, row in enumerate(rows):
        if index >= MAX_EXPORT_ROWS:
            raise ExportTooLarge("Export exceeds the row budget.")
        projected = {field: row.get(field) for field in fields}
        if format == "csv":
            append(csv_line(spreadsheet_safe(projected[field]) for field in fields))
        else:
            append(("," if index else "") + json.dumps(
                projected, ensure_ascii=True, allow_nan=False, separators=(",", ":")
            ))
    if format == "json":
        append("]")
    return output.getvalue(), media_type
