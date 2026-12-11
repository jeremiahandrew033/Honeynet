"""Validate Python CycloneDX inventory against the release lock and enrich PURLs."""
import argparse
import json
from pathlib import Path
import re
from urllib.parse import quote


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def read_pins(text):
    result = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9.+!_-]+)", line)
        if not match:
            raise ValueError("Inventory contains a non-exact requirement.")
        name, version = match.groups()
        name = normalize(name)
        if name in result:
            raise ValueError("Duplicate package in inventory.")
        result[name] = version
    if not result:
        raise ValueError("Empty inventory.")
    return result


def verify_and_enrich(lock, resolved, bom):
    expected = read_pins(lock)
    if read_pins(resolved) != expected:
        raise ValueError("Resolved inventory differs from release lock.")
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError("Expected CycloneDX SBOM.")
    actual = {}
    components = bom.get("components", [])
    for component in components:
        name = normalize(component["name"])
        if name in actual:
            raise ValueError("Duplicate SBOM package.")
        actual[name] = component["version"]
    if actual != expected:
        raise ValueError("SBOM inventory differs from release lock.")
    for component in components:
        component["purl"] = ("pkg:pypi/" + quote(normalize(component["name"]), safe="")
                             + "@" + quote(component["version"], safe=""))
    return bom


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("lock", "resolved", "sbom"):
        parser.add_argument("--" + flag, type=Path, required=True)
    args = parser.parse_args()
    bom = verify_and_enrich(args.lock.read_text(encoding="utf-8"),
                            args.resolved.read_text(encoding="utf-8"),
                            json.loads(args.sbom.read_text(encoding="utf-8")))
    args.sbom.write_text(json.dumps(bom, indent=2) + "\n", encoding="utf-8")
    print("Verified and enriched Python SBOM:", len(bom["components"]), "components")


if __name__ == "__main__":
    main()
