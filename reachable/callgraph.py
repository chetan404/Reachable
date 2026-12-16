"""Step 4: static call graph + entry points, built with Python's `ast` module.

Nodes are dotted names. Project functions look like "helpers.fetch_preview",
third-party symbols look like "requests.get". An edge A -> B means "code in A
references B". Entry points are HTTP route handlers, `if __name__ == "__main__"`
blocks and module-level (startup) code. A vulnerability is *reachable* when a
path exists from an entry point to the vulnerable symbol.
"""
import ast
import os
import re

import networkx as nx

from .util import dist_for_import

SKIP_DIRS = {"venv", ".venv", "env", "node_modules", "__pycache__", "tests", "test",
             "build", "dist", "site-packages", "output", "cache", "docs"}
ROUTE_ATTRS = {"route", "get", "post", "put", "delete", "patch", "head", "options", "websocket"}
RENDER_FILE = {"flask.render_template", "flask.templating.render_template"}
RENDER_STRING = {"flask.render_template_string", "flask.templating.render_template_string"}
TEMPLATE_EXT = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".txt", ".xml")
KIND_RANK = {"http": 0, "main": 1, "startup": 2}


def _is_main_check(test):
    return (
        isinstance(test, ast.Compare)
        and isinstance(test.left, ast.Name) and test.left.id == "__name__"
        and len(test.comparators) == 1
        and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value == "__main__"
    )


class ModuleInfo:
    def __init__(self, name, rel, tree, is_init):
        self.name, self.rel, self.tree, self.is_init = name, rel, tree, is_init
        self.imports = {}       # local alias -> fully qualified name
        self.var_types = {}     # module-level variable -> class fq name
        self.func_nodes = {}    # function id -> (ast node, enclosing class id)
        self.main_if = None


class CodeIndex:
    def __init__(self, root, call_safety=None, kwarg_rules=None, template_filters=()):
        self.root = os.path.abspath(root)
        self.call_safety = call_safety or {}
        self.kwarg_rules = kwarg_rules or []
        self.template_filters = list(template_filters)
        self.G = nx.DiGraph()
        self.modules = {}
        self.entries = {}
        self.templates = {}
        self.imported_dists = set()
        self.project_tops = set()
        self.parse_errors = []
        self.reach = {}
        self.files_scanned = 0

    # ------------------------------------------------------------------ build
    def build(self):
        self._discover()
        for m in self.modules.values():
            self._collect_imports(m)
        for m in self.modules.values():
            self._collect_defs(m)
        for m in self.modules.values():
            self._collect_module_vars(m)
        for m in self.modules.values():
            self._scan_module(m)
        self._compute_reachability()
        return self

    def _discover(self):
        py_files = []
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, self.root).replace(os.sep, "/")
                if fn.endswith(".py"):
                    py_files.append((full, rel))
                elif fn.lower().endswith(TEMPLATE_EXT):
                    try:
                        with open(full, encoding="utf-8", errors="replace") as fh:
                            text = fh.read()
                    except OSError:
                        continue
                    parts = rel.split("/")
                    keys = {rel, fn}
                    if "templates" in parts:
                        keys.add("/".join(parts[parts.index("templates") + 1:]))
                    for k in keys:
                        self.templates.setdefault(k, (rel, text))
        for full, rel in sorted(py_files):
            try:
                with open(full, encoding="utf-8", errors="replace") as fh:
                    tree = ast.parse(fh.read(), filename=rel)
            except SyntaxError as exc:
                self.parse_errors.append(f"{rel}: {exc.msg} (line {exc.lineno})")
                continue
            modname = rel[:-3].replace("/", ".")
            is_init = modname.endswith(".__init__") or modname == "__init__"
            if is_init:
                modname = modname.rsplit(".__init__", 1)[0] if "." in modname else "__init__"
            self.modules[modname] = ModuleInfo(modname, rel, tree, is_init)
            self.files_scanned += 1
        self.project_tops = {n.split(".")[0] for n in self.modules}

    # ----------------------------------------------------------------- imports
    def _note_import(self, top):
        if top and top not in self.project_tops:
            self.imported_dists.add(dist_for_import(top))

    def _collect_imports(self, m):
        for node in ast.walk(m.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    top = a.name.split(".")[0]
                    if a.asname:
                        m.imports[a.asname] = a.name
                    else:
                        m.imports[top] = top
                    self._note_import(top)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    parts = m.name.split(".")
                    base = parts if m.is_init else parts[:-1]
                    if node.level > 1:
                        base = base[: max(0, len(base) - (node.level - 1))]
                    modname = ".".join(base + ([node.module] if node.module else []))
                else:
                    modname = node.module or ""
                for a in node.names:
                    if a.name == "*":
                        continue
                    m.imports[a.asname or a.name] = f"{modname}.{a.name}" if modname else a.name
                if modname and not node.level:
                    self._note_import(modname.split(".")[0])

    # -------------------------------------------------------------- definitions
    def _collect_defs(self, m):
        mod_node = f"{m.name}.<module>"
        self.G.add_node(mod_node, project=True, kind="module", file=m.rel, line=1)
        self.entries[mod_node] = {"kind": "startup", "label": f"import {m.rel}"}
        self._defs(m, m.tree.body, m.name, None, None)
        if m.main_if is not None:
            main_node = f"{m.name}.<main>"
            self.G.add_node(main_node, project=True, kind="module", file=m.rel, line=m.main_if.lineno)
            self.entries[main_node] = {"kind": "main", "label": f"python {m.rel}"}

    def _defs(self, m, body, prefix, cls, parent_func):
        G = self.G
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fid = f"{prefix}.{node.name}"
                G.add_node(fid, project=True, kind="function", file=m.rel, line=node.lineno)
                m.func_nodes[fid] = (node, cls)
                if cls and parent_func is None:
                    G.add_edge(cls, fid, file=m.rel, line=node.lineno)
                if parent_func:
                    G.add_edge(parent_func, fid, file=m.rel, line=node.lineno)
                self._detect_entry(fid, node)
                self._defs(m, node.body, fid, cls, fid)
            elif isinstance(node, ast.ClassDef):
                cid = f"{prefix}.{node.name}"
                G.add_node(cid, project=True, kind="class", file=m.rel, line=node.lineno)
                self._defs(m, node.body, cid, cid, None)
            elif isinstance(node, ast.If) and prefix == m.name and _is_main_check(node.test):
                m.main_if = node
                self._defs(m, node.orelse, prefix, cls, parent_func)
            elif isinstance(node, (ast.If, ast.Try, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
                for attr in ("body", "orelse", "finalbody"):
                    self._defs(m, getattr(node, attr, []) or [], prefix, cls, parent_func)
                for h in getattr(node, "handlers", []) or []:
                    self._defs(m, h.body, prefix, cls, parent_func)

    def _detect_entry(self, fid, node):
        for dec in node.decorator_list:
            call = dec if isinstance(dec, ast.Call) else None
            func = dec.func if call else dec
            if isinstance(func, ast.Attribute) and func.attr in ROUTE_ATTRS:
                path = "?"
                if call and call.args and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str):
                    path = call.args[0].value
                if func.attr == "route":
                    methods = ["GET"]
                    for kw in (call.keywords if call else []):
                        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                            methods = [e.value for e in kw.value.elts if isinstance(e, ast.Constant)] or methods
                    label = f"{'/'.join(methods)} {path}"
                else:
                    label = f"{func.attr.upper()} {path}"
                self.entries[fid] = {"kind": "http", "label": label}
                return

    # ------------------------------------------------------------ name resolving
    def _resolve_name(self, m, scope_node, scope_vars, cls, name):
        if name == "self" and cls:
            return cls
        if name in scope_vars:
            return scope_vars[name]
        nested = f"{scope_node}.{name}"
        if nested in self.G and self.G.nodes[nested].get("project"):
            return nested
        if name in m.imports:
            return m.imports[name]
        if name in m.var_types:
            return m.var_types[name]
        local = f"{m.name}.{name}"
        if local in self.G and self.G.nodes[local].get("project"):
            return local
        return None

    def _chain_fq(self, m, scope_node, scope_vars, cls, node):
        attrs = []
        while isinstance(node, ast.Attribute):
            attrs.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return None
        base = self._resolve_name(m, scope_node, scope_vars, cls, node.id)
        if base is None:
            return None
        return ".".join([base] + attrs[::-1])

    def _is_class_like(self, fq):
        if fq in self.G and self.G.nodes[fq].get("kind") == "class":
            return True
        return fq.split(".")[-1][:1].isupper()

    # ------------------------------------------------------------------ scanning
    def _walk_scope(self, stmts, skip_ids=()):
        stack = list(reversed(stmts))
        while stack:
            n = stack.pop()
            if id(n) in skip_ids:
                continue
            yield n
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                stack.extend(reversed(n.decorator_list))
                continue
            if isinstance(n, ast.ClassDef):
                stack.extend(reversed(n.decorator_list + n.bases))
                continue
            stack.extend(reversed(list(ast.iter_child_nodes(n))))

    def _collect_vars(self, m, scope_node, stmts, cls, skip_ids=()):
        scope_vars = {}
        for n in self._walk_scope(stmts, skip_ids):
            pairs = []
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                pairs.append((n.targets[0].id, n.value))
            elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
                pairs.append((n.target.id, n.value))
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for item in n.items:
                    if isinstance(item.optional_vars, ast.Name):
                        pairs.append((item.optional_vars.id, item.context_expr))
            for name, value in pairs:
                if isinstance(value, ast.Call):
                    fq = self._chain_fq(m, scope_node, scope_vars, cls, value.func)
                    if fq and self._is_class_like(fq):
                        scope_vars[name] = fq
        return scope_vars

    def _collect_module_vars(self, m):
        skip = {id(m.main_if)} if m.main_if is not None else set()
        m.var_types = self._collect_vars(m, f"{m.name}.<module>", m.tree.body, None, skip)

    def _scan_module(self, m):
        skip = {id(m.main_if)} if m.main_if is not None else set()
        self._scan_scope(m, f"{m.name}.<module>", m.tree.body, dict(m.var_types), None, skip)
        if m.main_if is not None:
            sv = {**m.var_types, **self._collect_vars(m, f"{m.name}.<main>", m.main_if.body, None)}
            self._scan_scope(m, f"{m.name}.<main>", m.main_if.body, sv, None, set())
        for fid, (node, cls) in m.func_nodes.items():
            sv = {**m.var_types, **self._collect_vars(m, fid, node.body, cls)}
            self._scan_scope(m, fid, node.body, sv, cls, set())

    def _add_edge(self, a, b, file, line):
        if a != b and not self.G.has_edge(a, b):
            self.G.add_edge(a, b, file=file, line=line)

    def _scan_scope(self, m, scope_node, stmts, scope_vars, cls, skip_ids):
        nodes = list(self._walk_scope(stmts, skip_ids))
        overrides = {}
        for n in nodes:
            if not isinstance(n, ast.Call):
                continue
            fq = self._chain_fq(m, scope_node, scope_vars, cls, n.func)
            if not fq:
                continue
            rule = self.call_safety.get(fq)
            if rule and self._is_safe_call(m, scope_node, scope_vars, cls, n, rule):
                overrides[id(n.func)] = fq + "[safe]"
            for kr in self.kwarg_rules:
                if fq == kr["call"]:
                    for kw in n.keywords:
                        if kw.arg == kr["kwarg"] and isinstance(kw.value, ast.Constant) and kw.value.value == kr["value"]:
                            self._add_edge(scope_node, kr["emits"], m.rel, n.lineno)
            if fq in RENDER_FILE or fq in RENDER_STRING:
                self._template_edges(m, scope_node, n, fq in RENDER_STRING)
        for n in nodes:
            if isinstance(n, (ast.Name, ast.Attribute)) and isinstance(getattr(n, "ctx", None), ast.Load):
                fq = overrides.get(id(n)) or self._chain_fq(m, scope_node, scope_vars, cls, n)
                if fq:
                    self._add_edge(scope_node, fq, m.rel, n.lineno)

    def _is_safe_call(self, m, scope_node, scope_vars, cls, call, rule):
        node = None
        for kw in call.keywords:
            if kw.arg == rule["kwarg"]:
                node = kw.value
        if node is None and len(call.args) > rule["arg_index"]:
            node = call.args[rule["arg_index"]]
        if node is None:
            return False
        fq = self._chain_fq(m, scope_node, scope_vars, cls, node)
        last = (fq or getattr(node, "id", None) or getattr(node, "attr", "") or "").split(".")[-1]
        return last in rule["safe_names"]

    def _template_edges(self, m, scope_node, call, is_string):
        if not call.args or not isinstance(call.args[0], ast.Constant) or not isinstance(call.args[0].value, str):
            return
        if is_string:
            rel, text = m.rel, call.args[0].value
        else:
            hit = self.templates.get(call.args[0].value)
            if not hit:
                return
            rel, text = hit
        for flt in self.template_filters:
            mo = re.search(r"\|\s*" + re.escape(flt) + r"\b", text)
            if mo:
                line = text.count("\n", 0, mo.start()) + 1
                self._add_edge(scope_node, f"jinja2.filters.{flt}", rel, line)

    # -------------------------------------------------------------- reachability
    def _compute_reachability(self):
        order = sorted((e for e in self.entries if e in self.G), key=lambda e: KIND_RANK[self.entries[e]["kind"]])
        for e in order:
            rank = KIND_RANK[self.entries[e]["kind"]]
            for node, path in nx.single_source_shortest_path(self.G, e).items():
                cur = self.reach.get(node)
                if cur is None:
                    self.reach[node] = (e, path)
                else:
                    cur_rank = KIND_RANK[self.entries[cur[0]]["kind"]]
                    if rank == cur_rank and len(path) < len(cur[1]):
                        self.reach[node] = (e, path)

    def _label(self, node):
        if self.G.nodes[node].get("kind") == "function":
            return f"{node}()"
        return node

    def _describe(self, entry, path):
        steps = []
        for i, node in enumerate(path):
            data = self.G.nodes[node]
            if i == 0:
                label = self.entries[entry]["label"]
                where = f"{data.get('file', '?')}:{data.get('line', '?')}"
            else:
                label = self._label(node)
                ed = self.G.edges[path[i - 1], node]
                where = f"{ed.get('file', '?')}:{ed.get('line', '?')}"
            steps.append({"node": node, "label": label, "where": where})
        return {
            "entry": entry,
            "kind": self.entries[entry]["kind"],
            "entry_label": self.entries[entry]["label"],
            "steps": steps,
        }

    def find_paths(self, symbol, limit=3):
        """Shortest path from each entry point to `symbol`, exposed routes first."""
        if symbol not in self.reach:
            return []
        found = []
        for e in self.entries:
            if e in self.G and symbol in self.G and nx.has_path(self.G, e, symbol):
                p = nx.shortest_path(self.G, e, symbol)
                found.append((KIND_RANK[self.entries[e]["kind"]], len(p), e, p))
        found.sort(key=lambda t: t[:3])
        return [self._describe(e, p) for _, _, e, p in found[:limit]]

    def symbol_defined_but_unreachable(self, symbol):
        """If code references `symbol` but no entry point reaches it, say where."""
        if symbol in self.G and symbol not in self.reach:
            for pred in self.G.predecessors(symbol):
                ed = self.G.edges[pred, symbol]
                return {"caller": pred, "where": f"{ed.get('file')}:{ed.get('line')}"}
        return None

    def used_dists(self):
        """Distribution name -> best reachable node that belongs to it."""
        best = {}
        for node, (entry, path) in self.reach.items():
            if self.G.nodes[node].get("project") or ":" in node:
                continue  # project code and synthetic markers (e.g. werkzeug.debug:enabled) are not package use
            root = node.split(".")[0].split(":")[0]
            if root in self.project_tops:
                continue
            dist = dist_for_import(root)
            key = (KIND_RANK[self.entries[entry]["kind"]], len(path), -node.count("."), node)
            if dist not in best or key < best[dist][0]:
                best[dist] = (key, node, entry, path)
        return {d: (node, entry, path) for d, (_, node, entry, path) in best.items()}

    def package_path(self, dist):
        hit = self.used_dists().get(dist)
        if not hit:
            return None
        node, entry, path = hit
        return self._describe(entry, path)
