# Submission checklist (deadline: evening of Dec 17)

## Today (Dec 16): get it running and capture the build journey
- [ ] Unzip, create the virtual environment, `pip install -r requirements.txt` (see README).
- [ ] `python -m pytest -q` shows 16 passed.
- [ ] **Start a screen recording now** and keep it running while you work. The organisers asked for short clips of your development journey. Good clips: first run, reading the funnel, adding a new curated CVE to `data/symbol_map.json`, running tests, rehearsing the demo.
- [ ] `python run_analysis.py --advisories live --refresh` on a machine with internet. Write down the funnel numbers.
- [ ] Open `output/report.html` and check the findings look right.
- [ ] Set `ANTHROPIC_API_KEY` and rerun to get LLM explanations (optional, better demo).

## Make it yours (worth doing, one or two of these)
- [ ] Add 3 to 5 more entries to `data/symbol_map.json` for CVEs you verified against the advisory text.
- [ ] Run against a second public Python project: `--target <path>`. Mention the result in the video only if it looks good.
- [ ] Add your name and contact line to the README.

## Dec 17 morning: publish
- [ ] Create a **public** GitHub repository.
- [ ] From the project folder:
  ```
  git init
  git add .
  git commit -m "Reachable: supply chain risk intelligence"
  git branch -M main
  git remote add origin https://github.com/<you>/<repo>.git
  git push -u origin main
  ```
- [ ] Open the repo in a private/incognito window to confirm it is public.
- [ ] Clone it into a fresh folder and follow the README exactly. It must work from scratch.
- [ ] Confirm `cache/`, `output/` and any API key are **not** committed (`.gitignore` covers them). Optionally commit a generated `output/report.html` and `docs/` screenshot so judges can see results without running anything.

## Video (max 3 minutes)
- [ ] Follow `DEMO_SCRIPT.md`, using your live numbers.
- [ ] Final length under 3:00, audio clear, text readable.
- [ ] Upload where the organisers asked (check the WhatsApp message / form).

## Submit
- [ ] GitHub URL, demo video, and the build-journey clips.
- [ ] Submit **before** the evening deadline; leave time for upload problems.

## If you reach the Top 10 (finale Dec 20)
Be ready to answer:
- Why static analysis instead of just asking an LLM? (Verifiable evidence, no hallucinated findings.)
- What if the advisory has no function data? (Package-level fallback with lower confidence, clearly labelled.)
- What does it miss? (Dynamic calls, non-Python code, conditions inside advisories.)
- How would this ship? (CI gate on reachable Critical/High, upgrade PRs.)
