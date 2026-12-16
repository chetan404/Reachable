"""Step 5: decide reachability evidence and score every finding."""
import json
import os

from .callgraph import KIND_RANK
from .osv_client import DATA_DIR
from .util import norm

EXPOSURE_BASE = {"http": 55, "main": 40, "startup": 35}
EXPOSURE_NAME = {"http": "public HTTP route", "main": "dev server / CLI entry", "startup": "application startup code"}
EVIDENCE_ADJUST = {"function": 0, "package": -15, "transitive": -25}
REACHABLE_EVIDENCE = set(EVIDENCE_ADJUST)
CONFIDENCE = {
    "function": "High: the vulnerable function is called (function-level)",
    "package": "Medium: the package is used, but the advisory names no function (package-level)",
    "transitive": "Low-Medium: the package is only used indirectly, through another package",
}
TIERS = [(88, "Critical"), (70, "High"), (45, "Medium"), (0, "Low")]


def tier_for(score):
    for floor, name in TIERS:
        if score >= floor:
            return name
    return "Low"


class Dependencies:
    def __init__(self, path=None):
        path = path or os.path.join(DATA_DIR, "dependency_map.json")
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        self.map = {norm(k): [norm(x) for x in v] for k, v in raw.items() if not k.startswith("_")}

    def closure(self, dist):
        seen, stack = set(), [dist]
        while stack:
            for d in self.map.get(stack.pop(), []):
                if d not in seen:
                    seen.add(d)
                    stack.append(d)
        return seen

    def transitive_parent(self, dist, used):
        for parent in sorted(used):
            if parent != dist and dist in self.closure(parent):
                return parent
        return None


def assess(adv, sym_entry, index, deps):
    """Classify one advisory. Returns evidence class, paths and plain-English reasons."""
    dist = norm(adv["package"])
    used = index.used_dists()
    symbols = (sym_entry or {}).get("symbols") or []
    parent = None if dist in used else deps.transitive_parent(dist, set(used))
    if dist in used:
        state = "direct"
    elif parent:
        state = "transitive"
    elif dist in index.imported_dists:
        state = "imported-only"
    else:
        state = "absent"

    if symbols:
        paths = []
        for sym in symbols:
            paths += index.find_paths(sym, limit=2)
        paths.sort(key=lambda p: (KIND_RANK[p["kind"]], len(p["steps"])))
        if paths:
            return {"evidence": "function", "paths": paths[:3], "symbols": symbols,
                    "reasons": [f"Vulnerable function is called: {paths[0]['steps'][-1]['node'].replace('[safe]', '')}"]}
        if state == "absent":
            return {"evidence": "not-used", "paths": [], "symbols": symbols,
                    "reasons": [f"{adv['package']} is not imported by the analysed code (installed but unused)."]}
        reasons = [f"The vulnerable function ({', '.join(symbols[:3])}) is never called from any entry point."]
        for sym in symbols:
            dead = index.symbol_defined_but_unreachable(sym)
            if dead:
                reasons.append(f"It is referenced in {dead['caller']} ({dead['where']}), but nothing reachable calls that code.")
                break
        return {"evidence": "function-unused", "paths": [], "symbols": symbols, "reasons": reasons}

    if state == "direct":
        return {"evidence": "package", "paths": [index.package_path(dist)], "symbols": [],
                "reasons": [f"{adv['package']} is used by reachable code; the advisory has no function-level data."]}
    if state == "transitive":
        return {"evidence": "transitive", "paths": [index.package_path(parent)], "symbols": [], "parent": parent,
                "reasons": [f"{adv['package']} is not called directly but is a dependency of {parent}, which reachable code uses."]}
    if state == "imported-only":
        return {"evidence": "imported-unreachable", "paths": [], "symbols": [],
                "reasons": [f"{adv['package']} is imported, but only from code no entry point reaches."]}
    return {"evidence": "not-used", "paths": [], "symbols": [],
            "reasons": [f"{adv['package']} is not imported by the analysed code (installed but unused)."]}


def score_finding(adv, assessment):
    """Return (score, tier, reasons) for one assessed advisory."""
    ev = assessment["evidence"]
    if ev not in REACHABLE_EVIDENCE:
        return 0, "Not reachable", assessment["reasons"]
    kind = assessment["paths"][0]["kind"]
    score = EXPOSURE_BASE[kind] + EVIDENCE_ADJUST[ev] + adv["cvss"] * 3 + (5 if adv.get("fixed") else 0)
    reasons = list(assessment["reasons"])
    reasons.append(f"Reached from {EXPOSURE_NAME[kind]}: {assessment['paths'][0]['entry_label']}")
    reasons.append(f"Severity {adv['severity']} (CVSS {adv['cvss']})")
    reasons.append(f"Fix available: {adv['fixed']}" if adv.get("fixed") else "No fixed version listed in the advisory")
    return round(score, 1), tier_for(score), reasons
