"""Helper functions for the demo app."""
import requests
import yaml
from PIL import ImageMath


def parse_config(raw):
    """Parse a YAML document supplied by a user.

    PyYAML 5.3: yaml.load() without a Loader falls back to FullLoader, which is
    affected by CVE-2020-1747 and CVE-2020-14343.
    """
    return yaml.load(raw)


def parse_trusted_defaults(path):
    """Parse a local, trusted file. Explicit SafeLoader => not vulnerable."""
    with open(path) as fh:
        return yaml.load(fh, Loader=yaml.SafeLoader)


def fetch_preview(url):
    """Fetch a page the user pointed us at (follows redirects)."""
    resp = requests.get(url, timeout=5, allow_redirects=True)
    return {"status": resp.status_code, "length": len(resp.content)}


def legacy_pixel_filter(expression, image):
    """Dead code: nothing in the app calls this function any more.

    ImageMath.eval is the vulnerable function in CVE-2022-22817, but it can never
    be reached from a route, so the alert is noise for this application.
    """
    return ImageMath.eval(expression, img=image)
