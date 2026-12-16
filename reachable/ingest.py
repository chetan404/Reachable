"""Step 1: read dependency manifests and produce a CycloneDX SBOM."""
import datetime
import glob
import json
import os
import re

_PIN = re.compile(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*===?\s*([A-Za-z0-9_.\-+!]+)")


def parse_requirements(path):
    """Return (packages, warnings) from a requirements*.txt file. Only pinned lines count."""
    packages, warnings = [], []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.split("#")[0].strip()
            if not line or line.startswith(("-", "http", "git+")):
                continue
            m = _PIN.match(line)
            if m:
                packages.append({"name": m.group(1), "version": m.group(3), "source": os.path.basename(path)})
            else:
                warnings.append(f"{os.path.basename(path)}: skipped unpinned requirement '{line}'")
    return packages, warnings


def parse_pipfile_lock(path):
    packages, warnings = [], []
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        return [], [f"{os.path.basename(path)}: could not parse ({exc})"]
    for section in ("default",):
        for name, meta in (data.get(section) or {}).items():
            version = str(meta.get("version", "")).lstrip("=")
            if version:
                packages.append({"name": name, "version": version, "source": "Pipfile.lock"})
    return packages, warnings


def find_manifests(target):
    target = os.path.abspath(target)
    found = []
    for depth in ("", "*", os.path.join("*", "*")):
        found += glob.glob(os.path.join(target, depth, "requirements*.txt"))
        found += glob.glob(os.path.join(target, depth, "Pipfile.lock"))
        if found:
            break
    skip = ("venv", "node_modules", "site-packages", ".git")
    return sorted(p for p in found if not any(f"{os.sep}{s}{os.sep}" in p for s in skip))


def ingest(target):
    """Return (packages, warnings, manifests) for the target directory."""
    manifests = find_manifests(target)
    packages, warnings, seen = [], [], set()
    if not manifests:
        warnings.append("No requirements*.txt or Pipfile.lock found; nothing to analyse.")
    for path in manifests:
        if path.endswith("Pipfile.lock"):
            pk, wr = parse_pipfile_lock(path)
        else:
            pk, wr = parse_requirements(path)
        warnings += wr
        for p in pk:
            key = (p["name"].lower(), p["version"])
            if key not in seen:
                seen.add(key)
                packages.append(p)
    return packages, warnings, manifests


def build_sbom(packages, target_name):
    """Minimal CycloneDX 1.5 SBOM (JSON) listing the pinned components."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "tools": [{"vendor": "Reachable", "name": "reachable", "version": "1.0.0"}],
            "component": {"type": "application", "name": target_name},
        },
        "components": [
            {
                "type": "library",
                "name": p["name"],
                "version": p["version"],
                "purl": f"pkg:pypi/{p['name'].lower()}@{p['version']}",
            }
            for p in packages
        ],
    }
