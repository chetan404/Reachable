# 3-minute demo script

Record at 1080p. Browser zoom around 110%. Have `output/report.html` already generated from a **live** OSV run, and a terminal open in the project folder. Rehearse once; aim for 2:45 so you are safely under 3:00.

## 0:00 – 0:20  The problem
Show a plain list of alerts (the "Typical scanner output" panel in the report, or a scanner screenshot).

> "Every dependency scanner gives you this: a flat list of hundreds of CVEs. Developers can't tell which ones matter, so they ignore all of them. The real question is: can my code actually reach the vulnerable code?"

## 0:20 – 0:50  Run it
Terminal:

```
python run_analysis.py --advisories live
```

> "Reachable reads the dependency list, pulls the known vulnerabilities from OSV.dev, then builds a call graph of the application with Python's AST, starting from the public routes."

Point at the printed funnel.

> "[N] alerts. [M] are in code this app actually reaches. Only [P] are Critical or High."

## 0:50 – 1:40  The proof (the key moment)
Open `report.html`. Scroll to the funnel, then open the top Critical finding (PyYAML).

> "This isn't an opinion. Here is the exact path: the POST /config/import route calls parse_config, which calls yaml.load, with file and line number. An attacker-controlled request body reaches an unsafe loader."

Open one **Not reachable** item (Pillow ImageMath or Jinja2 urlize).

> "And this Critical-severity Pillow alert? The vulnerable function exists in the code, but only inside a helper that nothing calls. A scanner would page you for it. Reachable proves you can skip it."

Briefly mention the safe case:

> "It also knows yaml.safe_load and yaml.load with SafeLoader are fine, so the same package can be both safe and unsafe in one app."

## 1:40 – 2:15  The fix
Scroll to the Fix simulator. Tick PyYAML and requests.

> "Instead of 18 tickets I get a short upgrade plan. Tick PyYAML and requests and watch the funnel shrink. Four upgrades clear every priority finding."

## 2:15 – 2:40  Where AI fits
Open a finding's explanation (use a run with `ANTHROPIC_API_KEY` set if you can).

> "AI only does the last step: turning verified evidence into a plain-English explanation and fix. Detection is deterministic code, so the model can't hallucinate a vulnerability. Every claim links back to a file and line."

## 2:40 – 3:00  Honest close
> "Limits: static analysis misses dynamic calls, and function-level data is curated for a subset of CVEs, so the rest are labelled package-level with lower confidence. Next: JavaScript support and a CI gate that fails builds only on reachable Critical and High. Reachable: fewer alerts, proven risks."

## Recording checklist
- Use your real live numbers; don't read the placeholders above.
- Hide API keys and personal tabs.
- Keep the terminal font large; pause on the call path for 3 seconds.
- Export as MP4 and check it plays and is under 3:00.
