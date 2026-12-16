"""Step 3: map advisories to the vulnerable code symbols (function-level data)."""
import json
import os

from .osv_client import DATA_DIR


class SymbolMap:
    def __init__(self, data):
        self.vulns = data.get("vulns", {})
        self.call_safety = data.get("call_safety", {})
        self.kwarg_rules = data.get("kwarg_rules", [])

    @classmethod
    def load(cls, path=None):
        path = path or os.path.join(DATA_DIR, "symbol_map.json")
        with open(path, encoding="utf-8") as fh:
            return cls(json.load(fh))

    def lookup(self, advisory):
        """Entry for this advisory (matched on its ID or any alias), or None."""
        for key in [advisory["id"]] + list(advisory.get("aliases", [])):
            if key in self.vulns:
                return self.vulns[key]
        return None

    def template_filters(self):
        prefix = "jinja2.filters."
        return sorted({s[len(prefix):] for e in self.vulns.values() for s in e["symbols"] if s.startswith(prefix)})
