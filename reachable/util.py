"""Small shared helpers: name normalisation, import->package mapping, CVSS."""
import math
import re

# Import name -> PyPI distribution name, where they differ.
IMPORT_TO_DIST = {
    "yaml": "pyyaml",
    "PIL": "pillow",
    "cv2": "opencv-python",
    "bs4": "beautifulsoup4",
    "sklearn": "scikit-learn",
    "jwt": "pyjwt",
    "dateutil": "python-dateutil",
    "OpenSSL": "pyopenssl",
    "Crypto": "pycryptodome",
    "MySQLdb": "mysqlclient",
    "attr": "attrs",
    "docx": "python-docx",
    "dotenv": "python-dotenv",
    "serial": "pyserial",
    "flask_cors": "flask-cors",
    "flask_sqlalchemy": "flask-sqlalchemy",
    "jose": "python-jose",
    "magic": "python-magic",
    "psycopg2": "psycopg2-binary",
    "zmq": "pyzmq",
    "git": "gitpython",
    "ldap": "python-ldap",
    "usb": "pyusb",
}

LABEL_TO_CVSS = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 2.5}


def norm(name: str) -> str:
    """PEP 503 style normalisation of a distribution name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def dist_for_import(top_level: str) -> str:
    return norm(IMPORT_TO_DIST.get(top_level, top_level))


def severity_label(cvss: float) -> str:
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MODERATE"
    return "LOW"


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss3_score(vector: str) -> float:
    """CVSS v3.x base score from a vector string such as CVSS:3.1/AV:N/AC:L/..."""
    parts = dict(p.split(":") for p in vector.split("/")[1:])
    scope_changed = parts["S"] == "C"
    av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[parts["AV"]]
    ac = {"L": 0.77, "H": 0.44}[parts["AC"]]
    pr = {"N": 0.85, "L": 0.68 if scope_changed else 0.62, "H": 0.5 if scope_changed else 0.27}[parts["PR"]]
    ui = {"N": 0.85, "R": 0.62}[parts["UI"]]
    cia = {"H": 0.56, "L": 0.22, "N": 0.0}
    iss = 1 - (1 - cia[parts["C"]]) * (1 - cia[parts["I"]]) * (1 - cia[parts["A"]])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    if impact <= 0:
        return 0.0
    expl = 8.22 * av * ac * pr * ui
    raw = impact + expl
    if scope_changed:
        raw *= 1.08
    return _roundup(min(raw, 10.0))
