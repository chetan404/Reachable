import os
import textwrap

import pytest

from reachable.callgraph import CodeIndex
from reachable.ingest import parse_requirements
from reachable.osv_client import dedupe, from_snapshot, parse_osv_vuln
from reachable.pipeline import run
from reachable.scoring import Dependencies, assess, score_finding, tier_for
from reachable.symbols import SymbolMap
from reachable.util import cvss3_score, dist_for_import, norm

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SYM = SymbolMap.load()


def make_project(tmp_path, files):
    for name, body in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body))
    return CodeIndex(str(tmp_path), SYM.call_safety, SYM.kwarg_rules, SYM.template_filters()).build()


# ---------------------------------------------------------------- util / ingest
def test_name_mapping():
    assert norm("Flask_Cors") == "flask-cors"
    assert dist_for_import("yaml") == "pyyaml"
    assert dist_for_import("PIL") == "pillow"
    assert dist_for_import("cv2") == "opencv-python"
    assert dist_for_import("requests") == "requests"


def test_cvss_calculator_matches_known_vectors():
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1


def test_parse_requirements_skips_unpinned(tmp_path):
    f = tmp_path / "requirements.txt"
    f.write_text("Flask==1.1.2  # web\nrequests>=2\n-r other.txt\nPyYAML[extra]==5.3\n")
    pk, warn = parse_requirements(str(f))
    assert [(p["name"], p["version"]) for p in pk] == [("Flask", "1.1.2"), ("PyYAML", "5.3")]
    assert len(warn) == 1


# ------------------------------------------------------------------ advisories
def test_parse_osv_record_and_dedupe():
    ghsa = {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2020-0001", "PYSEC-2020-1"], "summary": "Bad thing",
            "database_specific": {"severity": "HIGH"},
            "affected": [{"package": {"name": "demo", "ecosystem": "PyPI"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}, {"fixed": "2.0.1"}]}]}]}
    pysec = {"id": "PYSEC-2020-1", "aliases": ["CVE-2020-0001"], "details": "Bad thing\nmore",
             "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
             "affected": [{"package": {"name": "demo", "ecosystem": "PyPI"},
                           "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}]}]}
    a = parse_osv_vuln(ghsa, "demo", "1.0.0")
    assert a["fixed"] == "1.2.0" and a["cvss"] == 8.0
    merged = dedupe([a, parse_osv_vuln(pysec, "demo", "1.0.0")])
    assert len(merged) == 1
    assert merged[0]["id"] == "CVE-2020-0001" and merged[0]["cvss"] == 9.8 and merged[0]["fixed"] == "1.2.0"


def test_snapshot_respects_version_ranges():
    old = from_snapshot([{"name": "PyYAML", "version": "5.3"}])
    new = from_snapshot([{"name": "PyYAML", "version": "6.0"}])
    assert {a["id"] for a in old} == {"CVE-2020-14343", "CVE-2020-1747"}
    assert new == []


# ------------------------------------------------------------------ call graph
def test_route_to_vulnerable_call_is_found(tmp_path):
    idx = make_project(tmp_path, {
        "app.py": """
            import yaml
            from flask import Flask, request
            import helpers
            app = Flask(__name__)

            @app.route("/imp", methods=["POST"])
            def imp():
                return helpers.parse(request.data)
        """,
        "helpers.py": """
            import yaml
            def parse(raw):
                return yaml.load(raw)
        """,
    })
    paths = idx.find_paths("yaml.load")
    assert paths and paths[0]["kind"] == "http"
    assert [s["node"] for s in paths[0]["steps"]] == ["app.imp", "helpers.parse", "yaml.load"]
    assert paths[0]["entry_label"] == "POST /imp"


def test_safe_loader_and_safe_load_are_not_hits(tmp_path):
    idx = make_project(tmp_path, {
        "app.py": """
            import yaml
            from flask import Flask
            app = Flask(__name__)

            @app.route("/a")
            def a():
                return yaml.load("x: 1", Loader=yaml.SafeLoader)

            @app.route("/b")
            def b():
                return yaml.safe_load("x: 1")
        """,
    })
    assert idx.find_paths("yaml.load") == []
    assert "yaml.load[safe]" in idx.reach


def test_dead_code_is_not_reachable(tmp_path):
    idx = make_project(tmp_path, {
        "app.py": """
            import yaml
            from flask import Flask
            app = Flask(__name__)

            @app.route("/")
            def home():
                return "ok"

            def never_called(raw):
                return yaml.load(raw)
        """,
    })
    assert idx.find_paths("yaml.load") == []
    dead = idx.symbol_defined_but_unreachable("yaml.load")
    assert dead and dead["caller"] == "app.never_called"


def test_import_aliases_and_instance_methods(tmp_path):
    idx = make_project(tmp_path, {
        "app.py": """
            import requests as rq
            from flask import Flask
            app = Flask(__name__)

            @app.get("/x")
            def x():
                with rq.Session() as s:
                    return s.get("http://example.test").text
        """,
    })
    assert idx.find_paths("requests.Session.get")
    assert idx.entries["app.x"]["label"] == "GET /x"


def test_debug_flag_and_template_filter_detection(tmp_path):
    idx = make_project(tmp_path, {
        "app.py": """
            from flask import Flask, render_template
            app = Flask(__name__)

            @app.route("/")
            def home():
                return render_template("p.html")

            if __name__ == "__main__":
                app.run(debug=True)
        """,
        "templates/p.html": "<p>{{ body | urlize }}</p>",
    })
    assert idx.find_paths("werkzeug.debug:enabled")[0]["kind"] == "main"
    assert idx.find_paths("jinja2.filters.urlize")[0]["kind"] == "http"


def test_syntax_error_is_reported_not_fatal(tmp_path):
    idx = make_project(tmp_path, {"ok.py": "x = 1\n", "bad.py": "def (:\n"})
    assert idx.files_scanned == 1 and idx.parse_errors


# --------------------------------------------------------------------- scoring
def test_tier_thresholds():
    assert tier_for(89) == "Critical" and tier_for(75) == "High" and tier_for(50) == "Medium" and tier_for(10) == "Low"


def test_unused_package_is_not_reachable(tmp_path):
    idx = make_project(tmp_path, {"app.py": "import os\n"})
    adv = {"id": "CVE-2019-6446", "aliases": [], "package": "numpy", "version": "1.16.0",
           "cvss": 9.8, "severity": "CRITICAL", "fixed": "1.16.3", "summary": "x"}
    a = assess(adv, SYM.lookup(adv), idx, Dependencies())
    assert a["evidence"] == "not-used"
    assert score_finding(adv, a)[1] == "Not reachable"


# ----------------------------------------------------------------- end to end
@pytest.fixture(scope="module")
def demo(tmp_path_factory):
    out = tmp_path_factory.mktemp("out")
    return run(os.path.join(ROOT, "demo_app"), advisories="snapshot", use_llm=False,
               out_dir=str(out / "o"), cache_dir=str(out / "c"))


def test_demo_funnel(demo):
    fn = demo["funnel"]
    assert fn["alerts"] == 18 and fn["not_reachable"] == 5 and fn["priority"] == 6
    assert demo["tiers"]["Critical"] == 2


def test_demo_contrast_cases(demo):
    by_id = {f["id"]: f for f in demo["findings"]}
    assert by_id["CVE-2020-14343"]["tier"] == "Critical"
    assert by_id["CVE-2022-22817"]["evidence"] == "function-unused"      # dead code
    assert by_id["CVE-2020-28493"]["evidence"] == "function-unused"      # template never uses urlize
    assert by_id["CVE-2019-6446"]["evidence"] == "not-used"              # never imported
    assert by_id["CVE-2019-11324"]["evidence"] == "transitive"           # via requests
    steps = [s["node"] for s in by_id["CVE-2020-14343"]["paths"][0]["steps"]]
    assert steps == ["app.import_config", "helpers.parse_config", "yaml.load"]


def test_demo_fix_plan_and_report(demo):
    plan = {p["key"]: p for p in demo["fix_plan"]}
    assert plan["pyyaml"]["to"] == "5.4" and plan["pyyaml"]["clears"] == 2
    assert "jinja2" not in plan and "numpy" not in plan
    out = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assert out  # silence linters; report content checked below via render
    from reachable.report import render
    page = render(demo)
    assert "18</span> alerts" in page and "helpers.parse_config()" in page and 'class="fixbox"' in page
