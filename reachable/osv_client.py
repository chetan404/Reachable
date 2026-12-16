"""Step 2: find known vulnerabilities for each pinned package.

Modes
  live      query OSV.dev (https://osv.dev) and cache every response under cache/
  snapshot  use the small bundled advisory subset (offline, demo only)
  auto      cached/live OSV data if available, otherwise the bundled snapshot
"""
import hashlib
import json
import os

import requests
from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion, Version

from .util import LABEL_TO_CVSS, cvss3_score, norm, severity_label

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


# --------------------------------------------------------------------------- parsing
def _fixed_version(vuln, pkg, version):
    """Smallest 'fixed' version above the installed one for this package, or None."""
    try:
        installed = Version(version)
    except InvalidVersion:
        installed = None
    candidates = []
    for aff in vuln.get("affected", []) or []:
        p = aff.get("package") or {}
        if norm(p.get("name", "")) != norm(pkg):
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    try:
                        v = Version(ev["fixed"])
                    except InvalidVersion:
                        continue
                    if installed is None or v > installed:
                        candidates.append(v)
    return str(min(candidates)) if candidates else None


def parse_osv_vuln(vuln, pkg, version):
    """Convert one OSV vulnerability record into Reachable's advisory dict."""
    aliases = [a for a in vuln.get("aliases", []) or [] if a != vuln["id"]]
    summary = vuln.get("summary") or (vuln.get("details") or "").strip().split("\n")[0][:240]
    cvss = None
    for sev in vuln.get("severity", []) or []:
        score = str(sev.get("score", ""))
        if score.startswith("CVSS:3"):
            try:
                cvss = cvss3_score(score)
                break
            except (KeyError, ValueError):
                pass
    if cvss is None:
        label = (vuln.get("database_specific") or {}).get("severity")
        if label:
            cvss = LABEL_TO_CVSS.get(str(label).upper())
    if cvss is None:
        cvss = 5.0
    return {
        "id": vuln["id"],
        "aliases": aliases,
        "package": pkg,
        "version": version,
        "summary": summary or "(no summary provided)",
        "cvss": float(cvss),
        "severity": severity_label(float(cvss)),
        "fixed": _fixed_version(vuln, pkg, version),
    }


def dedupe(advisories):
    """OSV lists one issue under several IDs (PYSEC, GHSA, CVE). Merge them per package."""
    by_pkg = {}
    for adv in advisories:
        by_pkg.setdefault((norm(adv["package"]), adv["version"]), []).append(adv)
    merged = []
    for group in by_pkg.values():
        parent = list(range(len(group)))

        def find(i):
            while parent[i] != i:
                parent[i] = parent[parent[i]]
                i = parent[i]
            return i

        owner = {}
        for i, adv in enumerate(group):
            for key in [adv["id"]] + list(adv["aliases"]):
                if key in owner:
                    parent[find(i)] = find(owner[key])
                else:
                    owner[key] = i
        clusters = {}
        for i in range(len(group)):
            clusters.setdefault(find(i), []).append(group[i])
        for items in clusters.values():
            ids = sorted({x for a in items for x in [a["id"]] + list(a["aliases"])})
            primary = next((i for i in ids if i.startswith("CVE-")), None) or next(
                (i for i in ids if i.startswith("GHSA-")), ids[0]
            )
            fixed = [Version(a["fixed"]) for a in items if a.get("fixed")]
            best = max(items, key=lambda a: a["cvss"])
            merged.append({
                **best,
                "id": primary,
                "aliases": [i for i in ids if i != primary],
                "fixed": str(min(fixed)) if fixed else None,
                "summary": next((a["summary"] for a in items if a["summary"] and not a["summary"].startswith("(")), best["summary"]),
            })
    return sorted(merged, key=lambda a: (norm(a["package"]), a["id"]))


# --------------------------------------------------------------------------- sources
def from_snapshot(packages, path=None):
    path = path or os.path.join(DATA_DIR, "advisory_snapshot.json")
    with open(path, encoding="utf-8") as fh:
        snap = json.load(fh)
    out = []
    for pkg in packages:
        try:
            ver = Version(pkg["version"])
        except InvalidVersion:
            continue
        for entry in snap["advisories"]:
            if norm(entry["package"]) != norm(pkg["name"]):
                continue
            if SpecifierSet(entry["specifier"]).contains(ver, prereleases=True):
                out.append({
                    "id": entry["id"], "aliases": [], "package": pkg["name"], "version": pkg["version"],
                    "summary": entry["summary"], "cvss": float(entry["cvss"]),
                    "severity": severity_label(float(entry["cvss"])), "fixed": entry.get("fixed"),
                })
    return out


def _cache_load(path):
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    return None


def _cache_save(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)


def fetch_live(packages, cache_dir, refresh=False, timeout=15):
    """Query OSV.dev. Responses are cached so later runs work offline."""
    key = hashlib.sha1(json.dumps(sorted((norm(p["name"]), p["version"]) for p in packages)).encode()).hexdigest()[:12]
    batch_path = os.path.join(cache_dir, f"osv_batch_{key}.json")
    batch = None if refresh else _cache_load(batch_path)
    from_cache = batch is not None
    if batch is None:
        queries = [{"package": {"name": p["name"], "ecosystem": "PyPI"}, "version": p["version"]} for p in packages]
        resp = requests.post(OSV_BATCH, json={"queries": queries}, timeout=timeout)
        resp.raise_for_status()
        results = resp.json().get("results", [])
        batch = [
            {"name": p["name"], "version": p["version"], "ids": [v["id"] for v in (res.get("vulns") or [])]}
            for p, res in zip(packages, results)
        ]
        _cache_save(batch_path, batch)
    advisories = []
    for entry in batch:
        for vid in entry["ids"]:
            vpath = os.path.join(cache_dir, f"osv_vuln_{vid}.json")
            vuln = None if refresh else _cache_load(vpath)
            if vuln is None:
                resp = requests.get(OSV_VULN.format(vid), timeout=timeout)
                resp.raise_for_status()
                vuln = resp.json()
                _cache_save(vpath, vuln)
            advisories.append(parse_osv_vuln(vuln, entry["name"], entry["version"]))
    label = "OSV.dev (cached)" if from_cache else "OSV.dev (live)"
    return dedupe(advisories), label


def get_advisories(packages, mode="auto", cache_dir="cache", refresh=False):
    """Return (advisories, source_label, warnings)."""
    warnings = []
    if mode == "snapshot":
        return dedupe(from_snapshot(packages)), "bundled snapshot (offline subset, unverified)", warnings
    if mode == "live":
        advs, label = fetch_live(packages, cache_dir, refresh)
        return advs, label, warnings
    try:
        advs, label = fetch_live(packages, cache_dir, refresh)
        return advs, label, warnings
    except Exception as exc:  # network down, blocked, rate limited ...
        warnings.append(
            f"OSV.dev was not reachable ({type(exc).__name__}); using the bundled offline snapshot. "
            "Run with network access (or --advisories live) for authoritative results."
        )
        return dedupe(from_snapshot(packages)), "bundled snapshot (offline subset, unverified)", warnings
