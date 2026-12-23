"""Validate the supported ATT&CK subset against an operator-pinned STIX 2.1 bundle."""
import hashlib
import hmac
import json
import math
from pathlib import Path
import re

from src.attack_mapping import CATALOG

MAX_STIX_BYTES = 128 * 1024 * 1024
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def strict_json(raw):
    """Reject duplicate keys, non-finite numbers and malformed JSON."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON key")
            result[key] = value
        return result

    def invalid_constant(_):
        raise ValueError("Non-finite JSON value")

    def finite_float(value):
        parsed = float(value)
        if not math.isfinite(parsed):
            raise ValueError("Non-finite JSON value")
        return parsed

    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant,
                          parse_float=finite_float)
    except (TypeError, UnicodeError, RecursionError, ValueError):
        raise ValueError("Invalid structured JSON") from None


def verify_catalog(path, expected_sha256, *, catalog=CATALOG):
    """Require active Enterprise technique/tactic pairs; never fetch data remotely.

    Digest pinning establishes byte identity against the operator's trusted hash,
    not the authenticity of a catalog obtained from an untrusted source.
    """
    if not isinstance(expected_sha256, str) or not SHA256.fullmatch(expected_sha256):
        raise ValueError("Supply a trusted lowercase SHA-256 catalog digest")
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_STIX_BYTES + 1)
    if len(raw) > MAX_STIX_BYTES:
        raise ValueError("STIX catalog exceeds size limit")
    digest = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(digest, expected_sha256):
        raise ValueError("STIX catalog digest mismatch")
    bundle = strict_json(raw)
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("Expected a STIX bundle")
    expected = set(catalog) | {tactic_id for _, _, tactic_id in catalog.values()}
    found = {}
    for obj in bundle["objects"]:
        if not isinstance(obj, dict) or obj.get("type") not in ("attack-pattern", "x-mitre-tactic"):
            continue
        if (obj.get("spec_version") != "2.1" or obj.get("revoked", False) is not False
                or obj.get("x_mitre_deprecated", False) is not False):
            continue
        domains = obj.get("x_mitre_domains", [])
        if not isinstance(domains, list) or "enterprise-attack" not in domains:
            continue
        refs = obj.get("external_references", [])
        if not isinstance(refs, list):
            continue
        for ref in refs:
            if not isinstance(ref, dict) or ref.get("source_name") != "mitre-attack":
                continue
            external_id = ref.get("external_id")
            if not isinstance(external_id, str) or external_id not in expected:
                continue
            if external_id in found:
                raise ValueError("Ambiguous active STIX catalog identity")
            found[external_id] = obj
    if set(found) != expected:
        raise ValueError("Required active Enterprise STIX objects missing")
    for technique, (name, tactic, tactic_id) in catalog.items():
        pattern, tactic_obj = found[technique], found[tactic_id]
        shortname = tactic.lower().replace(" ", "-")
        phases = pattern.get("kill_chain_phases", [])
        if (pattern.get("type") != "attack-pattern" or pattern.get("name") != name
                or tactic_obj.get("type") != "x-mitre-tactic" or tactic_obj.get("name") != tactic
                or tactic_obj.get("x_mitre_shortname") != shortname
                or not isinstance(phases, list)
                or not any(isinstance(p, dict) and p.get("kill_chain_name") == "mitre-attack"
                           and p.get("phase_name") == shortname for p in phases)):
            raise ValueError("STIX technique/tactic consistency check failed")
    return digest
