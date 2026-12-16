#!/usr/bin/env python3
"""Command-line entry point: python run_analysis.py [--target PATH] [--serve]"""
import argparse
import functools
import http.server
import os
import socketserver
import sys

from reachable.pipeline import run

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser(description="Reachable: prove which vulnerable dependencies your code can hit.")
    ap.add_argument("--target", default=os.path.join(HERE, "demo_app"), help="folder containing the project (default: bundled demo_app)")
    ap.add_argument("--advisories", choices=["auto", "live", "snapshot"], default="auto",
                    help="auto: OSV.dev (cached) else bundled snapshot; live: OSV.dev only; snapshot: offline subset")
    ap.add_argument("--refresh", action="store_true", help="ignore cached OSV responses")
    ap.add_argument("--no-llm", action="store_true", help="use template explanations even if ANTHROPIC_API_KEY is set")
    ap.add_argument("--out", default=os.path.join(HERE, "output"))
    ap.add_argument("--cache", default=os.path.join(HERE, "cache"))
    ap.add_argument("--serve", action="store_true", help="serve the report at http://localhost:8000 after analysis")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()

    if not os.path.isdir(args.target):
        sys.exit(f"Target folder not found: {args.target}")
    res = run(args.target, args.advisories, not args.no_llm, args.out, args.cache, args.refresh)

    fn, tiers = res["funnel"], res["tiers"]
    print(f"\nTarget:            {res['meta']['target_name']}  ({res['meta']['files_scanned']} Python files, {fn['packages']} pinned packages)")
    print(f"Advisory source:   {res['meta']['advisory_source']}")
    print(f"Explanations:      {'LLM' if res['meta']['llm_used'] else 'template (no API key or --no-llm)'}")
    print("\nFunnel")
    print(f"  Scanner alerts                  {fn['alerts']}")
    print(f"  In packages your code uses      {fn['in_used_code']}")
    print(f"  Vulnerable code reachable       {fn['reachable']}")
    print(f"  Priority (Critical + High)      {fn['priority']}   (Critical {tiers['Critical']}, High {tiers['High']})")
    print(f"  Proven not reachable            {fn['not_reachable']}")
    print("\nTop findings")
    for f in [x for x in res["findings"] if x["reachable"]][:6]:
        print(f"  [{f['tier']:<8}] {f['package']} {f['version']}  {f['id']}  <- {f['paths'][0]['entry_label']}")
    print("\nFix plan")
    for p in res["fix_plan"]:
        print(f"  {p['package']} {p['from']} -> {p['to']}   clears {p['clears']} alert(s)")
    for w in res["meta"]["warnings"]:
        print(f"\nNOTE: {w}")
    report = os.path.join(args.out, "report.html")
    print(f"\nReport: {report}")

    if args.serve:
        handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=args.out)
        socketserver.TCPServer.allow_reuse_address = True
        with socketserver.TCPServer(("127.0.0.1", args.port), handler) as httpd:
            print(f"Open http://localhost:{args.port}/report.html  (Ctrl+C to stop)")
            try:
                httpd.serve_forever()
            except KeyboardInterrupt:
                pass


if __name__ == "__main__":
    main()
