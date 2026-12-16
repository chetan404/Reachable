"""Step 6: plain-language explanations.

Detection is deterministic code. The LLM never decides what is vulnerable: it only
receives the verified evidence and rewrites it for humans. Without an API key (or
if the call fails) a template produces the same facts, so the tool always works.
"""
import hashlib
import json
import os

import requests

API_URL = "https://api.anthropic.com/v1/messages"
DEFAULT_MODEL = "claude-sonnet-5-5"

SYSTEM_PROMPT = (
    "You are a careful application-security engineer. You are given verified evidence about one "
    "vulnerable dependency. Use ONLY the evidence provided. Do not invent CVE details, versions, "
    "code paths or exploit steps, and do not give exploit instructions. Reply with a JSON object "
    "with keys: explanation (3 short sentences for a developer), risk (one line), fix (exact action)."
)


def path_text(path):
    return " -> ".join(f"{s['label']} [{s['where']}]" for s in path["steps"])


def fix_text(f):
    if f.get("fixed"):
        return f"Upgrade {f['package']} from {f['version']} to {f['fixed']} or later (pip install '{f['package']}>={f['fixed']}')."
    return f"No fixed version is listed for {f['package']}; review the advisory and consider replacing or isolating it."


def template_explanation(f):
    head = f"{f['package']} {f['version']} is affected by {f['id']}: {f['summary'].rstrip('.')}."
    path = f["paths"][0] if f.get("paths") else None
    where = path_text(path) if path else ""
    if f["evidence"] == "function":
        body = f"Your code reaches the vulnerable function: {where}."
    elif f["evidence"] == "package":
        body = (f"Reachable code uses {f['package']} ({where}). The advisory does not name a specific function, "
                "so treat this as likely relevant until reviewed.")
    else:
        body = (f"{f['package']} is not called directly; it is a dependency of {f.get('parent')}, "
                f"which reachable code uses ({where}). Fix it together with the next upgrade of {f.get('parent')}.")
    risk = f"{f['tier']} risk: {f['exposure']} can reach this code."
    return {"explanation": f"{head} {body}", "risk": risk, "fix": fix_text(f)}


def _llm_explanation(f, cache_dir):
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        return None
    evidence = {k: f.get(k) for k in ("package", "version", "id", "aliases", "summary", "cvss", "fixed", "evidence", "exposure", "tier")}
    evidence["call_path"] = path_text(f["paths"][0]) if f.get("paths") else None
    payload = json.dumps(evidence, sort_keys=True)
    model = os.environ.get("REACHABLE_MODEL", DEFAULT_MODEL)
    cpath = os.path.join(cache_dir, "explain_" + hashlib.sha1((model + payload).encode()).hexdigest()[:16] + ".json")
    if os.path.exists(cpath):
        with open(cpath, encoding="utf-8") as fh:
            return json.load(fh)
    resp = requests.post(
        API_URL,
        headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"},
        json={"model": model, "max_tokens": 500, "system": SYSTEM_PROMPT,
              "messages": [{"role": "user", "content": "Evidence:\n" + payload}]},
        timeout=40,
    )
    resp.raise_for_status()
    text = resp.json()["content"][0]["text"].strip()
    text = text[text.find("{"): text.rfind("}") + 1]
    data = json.loads(text)
    out = {k: str(data[k]) for k in ("explanation", "risk", "fix")}
    os.makedirs(cache_dir, exist_ok=True)
    with open(cpath, "w", encoding="utf-8") as fh:
        json.dump(out, fh)
    return out


def explain(f, use_llm=True, cache_dir="cache"):
    """Attach explanation/risk/fix to a reachable finding. Returns the source used."""
    if use_llm:
        try:
            out = _llm_explanation(f, cache_dir)
            if out:
                f.update(out)
                return "llm"
        except Exception:
            pass  # fall through to the template
    f.update(template_explanation(f))
    return "template"
