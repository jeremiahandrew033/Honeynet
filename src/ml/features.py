"""Centralized feature definitions and extraction logic for ML classification.

Guarantees identical feature ordering, types, and defaults across training and inference.
"""

from typing import Any, Dict, List, Mapping, Sequence, Union
from math import isfinite

# Exact feature ordering specified by the honeypot system requirements
FEATURE_NAMES: Sequence[str] = (
    "duration_sec",
    "login_attempts",
    "login_successes",
    "commands_count",
    "downloads_count",
    "has_suspicious_tool",
    "has_root_attempt",
    "has_recon_command",
)

NUMERIC_FEATURES = {
    "duration_sec",
    "login_attempts",
    "login_successes",
    "commands_count",
    "downloads_count",
}

BINARY_FEATURES = {
    "has_suspicious_tool",
    "has_root_attempt",
    "has_recon_command",
}


def extract_features(session: Union[Mapping[str, Any], Any]) -> List[float]:
    """Extract and validate the exact 8-element feature vector from a session record.

    Works identically on dict, sqlite3.Row, or object mappings.
    Ensures identical feature ordering, type casting, and defaults.

    Returns:
        List[float]: Exactly 8 numerical features in specified sequence.
    """
    if session is None:
        raise ValueError("Cannot extract features from None")

    vector: List[float] = []

    for name in FEATURE_NAMES:
        # Access value via dict-like key access
        val = None
        if hasattr(session, "__getitem__"):
            try:
                val = session[name]
            except (KeyError, IndexError, TypeError):
                val = None
        elif hasattr(session, name):
            val = getattr(session, name, None)

        if name in NUMERIC_FEATURES:
            if val is None:
                vector.append(0.0)
            else:
                try:
                    num_val = float(val)
                    # Protect against negative or NaN values
                    if not isfinite(num_val) or num_val < 0.0:
                        vector.append(0.0)
                    else:
                        vector.append(num_val)
                except (ValueError, TypeError, OverflowError):
                    vector.append(0.0)

        elif name in BINARY_FEATURES:
            if val is None:
                vector.append(0.0)
            else:
                try:
                    int_val = int(val)
                    vector.append(1.0 if int_val > 0 else 0.0)
                except (ValueError, TypeError, OverflowError):
                    vector.append(0.0)

    return vector

