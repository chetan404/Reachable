"""Demo storefront API used to showcase Reachable.

It intentionally pins old, vulnerable dependencies (see requirements.txt) and
mixes three situations on purpose:

  1. Vulnerable code the app REALLY calls from a public route   (PyYAML, requests, Flask session, Pillow)
  2. Vulnerable code that is present but NEVER called            (Pillow ImageMath, Jinja2 filters)
  3. Packages that are installed but never imported              (numpy, paramiko)

Nothing here is a working exploit and the app is never started by the analyzer.
"""
import os

import requests  # noqa: F401  (used through helpers, imported for clarity)
import yaml
from flask import Flask, jsonify, render_template, request, session
from PIL import Image

import helpers

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-only-change-me")

# Startup code: trusted local file, parsed with an explicit SafeLoader (not exploitable).
DEFAULTS = helpers.parse_trusted_defaults(
    os.path.join(os.path.dirname(__file__), "defaults.yaml")
)


@app.route("/")
def index():
    return render_template("index.html", title="Demo Store")


@app.route("/login", methods=["POST"])
def login():
    session["user"] = request.form.get("user", "guest")
    return jsonify(ok=True)


@app.route("/config/import", methods=["POST"])
def import_config():
    # Untrusted request body goes into helpers.parse_config -> yaml.load (unsafe on PyYAML 5.3)
    cfg = helpers.parse_config(request.data)
    return jsonify(keys=sorted(cfg))


@app.route("/config/validate", methods=["POST"])
def validate_config():
    # Same package, safe API: yaml.safe_load is not affected.
    data = yaml.safe_load(request.data)
    return jsonify(valid=isinstance(data, dict))


@app.route("/preview")
def preview():
    # User-supplied URL fetched with requests (redirect handling is what the advisories cover).
    return jsonify(helpers.fetch_preview(request.args.get("url", "")))


@app.route("/upload", methods=["POST"])
def upload():
    img = Image.open(request.files["file"])
    img.thumbnail((128, 128))
    return jsonify(size=img.size)


if __name__ == "__main__":
    app.run(debug=True)
