# Reachable

**Software supply-chain risk intelligence that proves which vulnerabilities your code can actually hit.**

Built for the December Online Hackathon 2026 (AI & Cybersecurity), Theme 6, PS 6.1: *AI-Powered Software Supply Chain Risk Intelligence*.

![Report preview](docs/report-preview.png)

## The problem

A normal dependency scan lists every known CVE in every package: hundreds of alerts, most of them irrelevant because the vulnerable code is never called. Teams cannot tell the few real risks from the noise.

## What Reachable does

1. **Ingest**: reads `requirements*.txt` / `Pipfile.lock` and writes a CycloneDX SBOM.
2. **Match**: asks [OSV.dev](https://osv.dev) for known vulnerabilities per pinned version (cached, so it works offline afterwards) and merges duplicate IDs (CVE / GHSA / PYSEC).
3. **Prove reachability**: builds a call graph with Python's `ast` module. Entry points are HTTP routes, `__main__` blocks and startup code. It follows imports, aliases, helper functions, class instances and template filters, and understands that `yaml.load(..., Loader=SafeLoader)` is safe.
4. **Score**: reachable function > reachable package > transitive, weighted by how exposed the entry point is, CVSS and whether a fix exists. Every finding carries a confidence label.
5. **Explain**: an LLM (optional) rewrites the verified evidence in plain language. It cannot invent findings because detection is deterministic code. Without an API key a template writes the same facts.
6. **Report**: one self-contained `output/report.html` with the funnel, call-path proof for each finding, a before/after view and a **fix simulator**.

## Run it (about 5 minutes)

Requirements: Python 3.10+.

```bash
git clone https://github.com/chetan404/Reachable.git reachable && cd reachable
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python run_analysis.py               # analyses the bundled demo_app
python run_analysis.py --serve       # same, then open http://localhost:8000/report.html
```

Outputs land in `output/`: `report.html`, `results.json`, `sbom.json`.

### Use real vulnerability data (do this before recording your demo)

```bash
python run_analysis.py --advisories live --refresh
```

This queries OSV.dev and caches the answers in `cache/`. **Use the numbers from this run** in your submission. The bundled offline snapshot (used automatically when OSV.dev is unreachable) is a small, hand-written subset that is *not* verified against OSV, so live runs will usually show more alerts, especially for Pillow.

### Optional: LLM explanations

```bash
export ANTHROPIC_API_KEY=your-key       # Windows PowerShell: $env:ANTHROPIC_API_KEY="your-key"
python run_analysis.py --advisories live
```

The model defaults to `claude-sonnet-5-5`; override with `REACHABLE_MODEL`. Use `--no-llm` to force templates.

### Analyse another project

```bash
git clone https://github.com/<owner>/<some-python-web-app> /tmp/target-app    # public code, local analysis only
python run_analysis.py --target /tmp/target-app --advisories live
```

Needs pinned requirements (`name==version`). Unpinned lines are skipped with a warning.

### Tests

```bash
python -m pytest -q
```

## The demo app

`demo_app/` is a small Flask API with deliberately old pins. It contains, on purpose:

| Situation | Example | Reachable's verdict |
|---|---|---|
| Vulnerable function called from a public route | `POST /config/import` -> `parse_config()` -> `yaml.load` | **Critical** |
| Same package, safe API | `yaml.safe_load`, `yaml.load(..., Loader=SafeLoader)` | not flagged as a call to the vulnerable function |
| Outbound request following redirects | `GET /preview` -> `requests.get` | **High** |
| Vulnerable function exists but is dead code | `ImageMath.eval` in an uncalled helper | not reachable (shows where it hides) |
| Vulnerable template filter never used | Jinja2 `urlize`, `xmlattr` | not reachable |
| Installed but never imported | numpy, paramiko | not reachable |
| Indirect dependency | urllib3, idna via `requests` | Medium (transitive, lower confidence) |

With live OSV.dev data (run 2026-12-16): 122 alerts -> 113 in used
packages -> 110 reachable -> 16 priority (2 Critical, 14 High), with 12
proven not reachable. Most of the other reachable alerts are
package-level or transitive findings with lower confidence (Medium). A
fix plan of nine package upgrades covers every reachable alert
upgrading Pillow alone clears 71. 

## Architecture

```
requirements.txt ──> ingest ──> SBOM (CycloneDX)
                        │
                        ▼
                   osv_client ──> advisories (OSV.dev live/cached, or snapshot)
                        │
 source code ──> callgraph (ast) ──> entry points + call graph
                        │                       │
                        ▼                       ▼
                    symbols (CVE -> vulnerable function) ──> scoring ──> explain (LLM/template)
                                                                │
                                                                ▼
                                       output/results.json + report.html (funnel, proof, fix simulator)
```

```
reachable/
  ingest.py      manifests -> packages, SBOM
  osv_client.py  OSV.dev client, cache, dedupe, snapshot fallback, CVSS v3 calculator
  symbols.py     loads data/symbol_map.json
  callgraph.py   AST call graph, entry points, safe-call and template-filter rules
  scoring.py     evidence classes, score, tiers
  explain.py     evidence-only LLM prompt + template fallback
  report.py      HTML report
  pipeline.py    orchestration, fix plan, funnel
data/            symbol_map.json, advisory_snapshot.json, dependency_map.json
demo_app/        vulnerable-by-design sample project
tests/           16 tests
```

## Limitations (stated openly)

- Static analysis cannot see dynamic behaviour (`getattr`, plugin loading, `eval`, framework magic beyond Flask/FastAPI-style route decorators).
- Function-level data comes from a hand-curated map (`data/symbol_map.json`) covering a subset of advisories. Others are reported at package level (medium confidence) or transitive level (low-medium) and labelled so. Extend the map by adding entries; each needs a source link.
- Class-level and attribute-level data flow is approximate: instance types are inferred only from direct assignments such as `s = requests.Session()`.
- "Reachable" means an entry point can reach the vulnerable code, not that it is exploitable. Advisory conditions still apply (for example the Flask session issue also needs a caching proxy).
- Python only in this version. Transitive dependencies come from a small built-in map in `data/dependency_map.json`.
- OSV batch results are not paginated beyond the first page per package.

## Safety statement

Strictly defensive. Reachable reads local source code and public advisory data. It contains no exploits, no malware, never scans or contacts a target system, and the demo app is never executed. The only network calls are to OSV.dev and, if you provide a key, an LLM API that receives advisory text and call paths only.

## Roadmap

JavaScript/npm support, CI integration (fail a build only on reachable Critical/High), automatic upgrade pull requests, function-level data imported from OSV `ecosystem_specific` fields, and VEX (CycloneDX) export of the "not affected" decisions.
