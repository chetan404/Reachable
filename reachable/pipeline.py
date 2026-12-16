"""Orchestrates ingest -> advisories -> call graph -> scoring -> explanation -> report."""
import datetime
import json
import os

from packaging.version import InvalidVersion, Version

from . import __version__
from .callgraph import CodeIndex
from .explain import explain
from .ingest import build_sbom, ingest
from .osv_client import get_advisories
from .report import render
from .scoring import CONFIDENCE, EXPOSURE_NAME, REACHABLE_EVIDENCE, Dependencies, assess, score_finding
from .symbols import SymbolMap
from .util import norm

TIER_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Not reachable": 4}


def _ver(v):
    try:
        return Version(v)
    except (InvalidVersion, TypeError):
        return None


def build_fix_plan(findings):
    """One upgrade per package: the highest fixed version among its reachable findings."""
    plan = []
    for pkg in sorted({norm(f["package"]) for f in findings}):
        group = [f for f in findings if norm(f["package"]) == pkg]
        reachable = [f for f in group if f["reachable"] and _ver(f.get("fixed"))]
        if not reachable:
            continue
        target = max((_ver(f["fixed"]) for f in reachable))
        clears = [f for f in group if _ver(f.get("fixed")) and _ver(f["fixed"]) <= target]
        for f in clears:
            f["fix_key"] = pkg
        plan.append({
            "key": pkg, "package": group[0]["package"], "from": group[0]["version"], "to": str(target),
            "clears": len(clears), "clears_ids": [f["id"] for f in clears],
            "clears_priority": sum(1 for f in clears if f["tier"] in ("Critical", "High")),
            "top_tier": min((f["tier"] for f in clears), key=lambda t: TIER_ORDER[t]),
        })
    plan.sort(key=lambda p: (TIER_ORDER[p["top_tier"]], -p["clears"], p["package"].lower()))
    return plan


def run(target, advisories="auto", use_llm=True, out_dir="output", cache_dir="cache", refresh=False):
    target = os.path.abspath(target)
    os.makedirs(out_dir, exist_ok=True)
    warnings = []

    packages, w, manifests = ingest(target)
    warnings += w
    with open(os.path.join(out_dir, "sbom.json"), "w", encoding="utf-8") as fh:
        json.dump(build_sbom(packages, os.path.basename(target)), fh, indent=2)

    advs, source, w = get_advisories(packages, advisories, cache_dir, refresh)
    warnings += w

    symmap = SymbolMap.load()
    index = CodeIndex(target, symmap.call_safety, symmap.kwarg_rules, symmap.template_filters()).build()
    warnings += [f"Could not parse {e}" for e in index.parse_errors]
    if index.files_scanned == 0:
        warnings.append("No Python files were analysed; every finding will be reported as not reachable.")
    deps = Dependencies()

    findings = []
    for adv in advs:
        entry = symmap.lookup(adv)
        a = assess(adv, entry, index, deps)
        score, tier, reasons = score_finding(adv, a)
        reachable = a["evidence"] in REACHABLE_EVIDENCE
        findings.append({
            **adv,
            "evidence": a["evidence"], "reachable": reachable, "tier": tier, "score": score,
            "confidence": CONFIDENCE.get(a["evidence"], "Not applicable: vulnerable code is not reachable"),
            "exposure": EXPOSURE_NAME[a["paths"][0]["kind"]] if reachable else None,
            "paths": [p for p in a["paths"] if p], "reasons": reasons, "symbols": a["symbols"],
            "parent": a.get("parent"),
            "symbol_note": entry["note"] if entry else None,
            "symbol_source": entry["source"] if entry else None,
        })
    findings.sort(key=lambda f: (TIER_ORDER[f["tier"]], -f["score"], f["package"].lower(), f["id"]))

    llm_used = False
    for f in findings:
        if f["reachable"]:
            f["explanation_source"] = explain(f, use_llm, cache_dir)
            llm_used = llm_used or f["explanation_source"] == "llm"
        else:
            f["explanation"] = " ".join(f["reasons"])
            f["fix"] = "No action needed for this application. Upgrade opportunistically."
            f["explanation_source"] = "template"

    plan = build_fix_plan(findings)
    tiers = {t: sum(1 for f in findings if f["tier"] == t) for t in TIER_ORDER}
    reachable_n = sum(1 for f in findings if f["reachable"])
    funnel = {
        "packages": len(packages),
        "alerts": len(findings),
        "in_used_code": sum(1 for f in findings if f["evidence"] not in ("not-used", "imported-unreachable")),
        "reachable": reachable_n,
        "priority": tiers["Critical"] + tiers["High"],
        "not_reachable": len(findings) - reachable_n,
    }
    results = {
        "meta": {
            "target": target, "target_name": os.path.basename(target.rstrip(os.sep)),
            "generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
            "advisory_source": source, "tool_version": __version__, "llm_used": llm_used,
            "manifests": [os.path.relpath(p, target) for p in manifests], "files_scanned": index.files_scanned,
            "warnings": warnings,
        },
        "funnel": funnel, "tiers": tiers, "fix_plan": plan, "findings": findings,
    }
    with open(os.path.join(out_dir, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    with open(os.path.join(out_dir, "report.html"), "w", encoding="utf-8") as fh:
        fh.write(render(results))
    return results
