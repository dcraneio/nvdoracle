"""Structure check for NVDOracle production code (2026-10-25).

Traces each entry point's full chain -- shell scripts it references, Python files it imports (following sys.path edits and
PYTHONPATH exports), compiled extension modules -- without executing any of it, then checks the chain against fixed rules.

Rules (a production chain fails on any of these unless docs/structure_exceptions.json carries decision for it):
  outside_repo     a script or module in the chain lives outside the repo root
  versioned_file   a file in the chain has a version suffix (_r4, _rev10t, rev10s, _v2, ...)
  retired_module   the chain imports pyrx, rustre or cvss_scan
  test_oracle      the chain reaches a file under tests/
  sys_path_edit    code edits sys.path (repo modules import as packages; nothing is spliced in by path)
  dynamic_load     importlib loading by file path or import_module/__import__
  exec_eval        exec, eval or compile
  reads_source     code opens a .py file or a module's __file__ as data
  hash_assert      an assert on a hash or build fingerprint (pinning other code instead of being it)
  monkey_patch     assignment to an attribute of an imported module
  unresolved       a path, import or script reference the tracer could not resolve (the chain is not statically known)

Usage (run with the interpreter the chain itself uses, on the host the chain runs on):
  python structure.py trace --root REPO_ROOT --entry PATH [--entry PATH ...] [--host NAME] --out TRACE.json
  python structure.py check --trace TRACE.json [--trace ...] [--exceptions EXC.json] [--out CHECK.json]
  python structure.py report --trace TRACE.json [--trace ...]
The trace records every node (path, kind, sha256 prefix, lines, inside-root) and every edge (from, to, how, line)."""
import argparse, ast, hashlib, importlib.machinery, json, os, re, sys

RULES = ("outside_repo", "versioned_file", "retired_module", "test_oracle", "sys_path_edit", "dynamic_load", "exec_eval",
         "reads_source", "hash_assert", "monkey_patch", "unresolved")
RETIRED = {"pyrx", "rustre", "cvss_scan"}
VERSIONED = re.compile(r"(?:_r\d+[a-z]*|_rev\d+[a-z]*|rev\d+[a-z]*|_v\d+[a-z]*)\.(?:py|sh)$")
SCRIPT_TOKEN = re.compile(r"[^\s\"'=;|&<>()]+\.(?:py|sh)\b")
UNKNOWN = None
KNOWN_THIRD = {"numpy", "pandas", "pyarrow", "scipy", "sklearn", "lightgbm", "duckdb", "orjson", "regex", "zstandard",
               "tokenizers", "pypdfium2", "selectolax", "lxml", "re2", "joblib", "narwhals", "cloudpickle", "polars"}


def sha8(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()[:8]


def nlines(p):
    with open(p, "rb") as f:
        return f.read().count(b"\n")


class Trace:
    def __init__(self, root, host):
        self.root = os.path.realpath(root)
        self.host = host
        self.nodes, self.edges, self.violations = {}, [], []
        self.stdlib = set(sys.stdlib_module_names)

    def inside(self, p):
        r = os.path.realpath(p)
        return r == self.root or r.startswith(self.root + os.sep)

    def node(self, path, kind, name=None):
        key = path if path else name
        if key in self.nodes:
            return key, False
        rec = {"path": path, "kind": kind, "name": name}
        if path and os.path.isfile(path):
            rec.update(sha8=sha8(path), lines=nlines(path), inside_root=self.inside(path))
        self.nodes[key] = rec
        return key, True

    def edge(self, src, dst, how, line):
        self.edges.append({"from": src, "to": dst, "how": how, "line": line})

    def flag(self, path, line, rule, detail):
        self.violations.append({"file": path, "line": line, "rule": rule, "detail": detail[:300]})

    def visit_file(self, path, pythonpath, origin_line=0):
        path = os.path.realpath(path)
        is_py = path.endswith(".py")
        key, new = self.node(path, "python" if is_py else "shell")
        if not new:
            return key
        if not self.inside(path):
            self.flag(path, 0, "outside_repo", path)
        if VERSIONED.search(os.path.basename(path)):
            self.flag(path, 0, "versioned_file", os.path.basename(path))
        if os.sep + "tests" + os.sep in path[len(self.root):] and self.inside(path):
            self.flag(path, 0, "test_oracle", path)
        if is_py:
            PyFile(self, path, pythonpath).run()
        else:
            ShFile(self, path, pythonpath).run()
        return key


# ---------------------------------------------------------------- shell

def _match_close(s, i):
    """index just past the parenthesis group opening at s[i] == '(' (parentheses counted; a command substitution's own quotes
    nest inside it, so quote characters are not treated as delimiters here)"""
    depth = 0
    while i < len(s):
        if s[i] == "(":
            depth += 1
        elif s[i] == ")":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(s)


class ShFile:
    ASSIGN = re.compile(r"(?:^|(?<=[\s;&|]))(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=")

    def __init__(self, tr, path, pythonpath):
        self.tr, self.path = tr, path
        self.env = {"HOME": os.path.expanduser("~"), "0": path}
        self.pythonpath = list(pythonpath)
        self.cwd = os.path.dirname(path)

    def value_at(self, s, i):
        """(raw value, end index) of an assignment value starting at s[i]"""
        j = i
        while j < len(s) and not s[j].isspace() and s[j] not in ";&|":
            if s[j] == '"':
                k = s.find('"', j + 1)
                j = len(s) if k < 0 else k + 1
            elif s[j] == "'":
                k = s.find("'", j + 1)
                j = len(s) if k < 0 else k + 1
            elif s.startswith("$(", j):
                j = _match_close(s, j + 1)
            elif s.startswith("${", j):
                k = s.find("}", j)
                j = len(s) if k < 0 else k + 1
            else:
                j += 1
        return s[i:j], j

    def expand(self, raw):
        """expanded string, or UNKNOWN if any part cannot be known statically"""
        v = raw.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            if v[0] == "'":
                return v[1:-1]
            v = v[1:-1]
        m = re.fullmatch(r'\$\(\s*cd\s+"?\$\(\s*dirname\s+"?\$0"?\s*\)(?P<rel>/[^"\s)]*)?"?\s*&&\s*pwd\s*\)', v)
        if m:  # the script's own folder, or a folder relative to it ($(cd "$(dirname "$0")/.." && pwd))
            return os.path.normpath(os.path.dirname(self.path) + (m.group("rel") or ""))
        if "$(" in v or "`" in v:
            return UNKNOWN
        out, ok = [], [True]

        def sub(m):
            body = m.group(1) or m.group(2)
            name, op, arg = re.match(r"([A-Za-z_0-9]+)(:?[-?=+])?(.*)", body).groups()
            val = self.env.get(name)
            if op in (":-", "-"):
                if val is None or (op == ":-" and val == ""):
                    val = self.expand(arg) if arg else ""
            if val is None:
                ok[0] = False
                return ""
            return val

        v = re.sub(r"\$\{([^}]*)\}|\$([A-Za-z_][A-Za-z0-9_]*|[0-9])", sub, v)
        if not ok[0]:
            return UNKNOWN
        if v.startswith("~"):
            v = os.path.expanduser(v)
        out.append(v)
        return "".join(out)

    def statements(self):
        text = open(self.path, encoding="utf-8", errors="replace").read().replace("\\\n", " ")
        for no, line in enumerate(text.split("\n"), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            yield no, re.sub(r"\s#[^\"']*$", "", s)

    def run(self):
        for no, s in self.statements():
            for m in self.ASSIGN.finditer(s):
                name = m.group(1)
                raw, _ = self.value_at(s, m.end())
                val = self.expand(raw)
                if val is UNKNOWN:
                    self.env.pop(name, None)
                else:
                    self.env[name] = val
                    if name == "PYTHONPATH":
                        self.pythonpath = [p for p in val.split(":") if p] + self.pythonpath
            cd = re.match(r"(?:^|.*[;&]\s*)cd\s+(\S+)\s*(?:$|[;&])", s)
            if cd and not s.lstrip().startswith(("trap", "OUT=")):
                d = self.expand(cd.group(1))
                if d and os.path.isdir(d):
                    self.cwd = d
            for m in SCRIPT_TOKEN.finditer(s):
                tok = m.group(0)
                if tok.count("${") > tok.count("}"):  # a default inside ${NAME:-...}: take the whole expansion
                    k = s.find("}", m.end())
                    tok = s[m.start():k + 1] if k >= 0 else tok
                if self.ASSIGN.match(tok):
                    continue
                if s[:m.start()].rstrip().endswith(("#", "echo")) or tok.startswith(("-", "<<")):
                    continue
                val = self.expand(tok)
                if val is UNKNOWN:
                    self.tr.flag(self.path, no, "unresolved", "script reference " + tok)
                    continue
                p = val if os.path.isabs(val) else os.path.join(self.cwd, val)
                if os.path.isfile(p):
                    self.tr.edge(self.path, self.tr.visit_file(p, self.pythonpath, no), "shell", no)
                elif "/" in tok or "$" in tok:
                    self.tr.flag(self.path, no, "unresolved", "missing file " + tok + " -> " + p)


# ---------------------------------------------------------------- python

class PyFile(ast.NodeVisitor):
    PATHFN = {"expanduser", "dirname", "abspath", "realpath", "join", "normpath"}

    def __init__(self, tr, path, pythonpath):
        self.tr, self.path = tr, path
        self.env = {"__file__": path}
        self.paths = [os.path.dirname(path)]
        self.pythonpath = list(pythonpath)
        self.mod_alias = set()
        self.hashed = set()

    def ev(self, n):
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            return n.value
        if isinstance(n, ast.Name):
            return self.env.get(n.id, UNKNOWN)
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            a, b = self.ev(n.left), self.ev(n.right)
            return UNKNOWN if a is UNKNOWN or b is UNKNOWN else a + b
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in self.PATHFN:
            args = [self.ev(a) for a in n.args]
            if any(a is UNKNOWN for a in args) or not args:
                return UNKNOWN
            return getattr(os.path, n.func.attr)(*args)
        return UNKNOWN

    def run(self):
        try:
            tree = ast.parse(open(self.path, encoding="utf-8").read(), self.path)
        except SyntaxError as e:
            self.tr.flag(self.path, e.lineno or 0, "unresolved", "syntax error: " + str(e))
            return
        self.visit(tree)

    def visit_Assign(self, n):
        # a name bound to an attribute of a module alias (v1 = r2._v1, mod = pkg.sub) is treated as a module alias too
        if len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) and isinstance(n.value, ast.Attribute) \
                and isinstance(n.value.value, ast.Name) and n.value.value.id in self.mod_alias:
            self.mod_alias.add(n.targets[0].id)
        if len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            v = self.ev(n.value)
            if v is not UNKNOWN:
                self.env[n.targets[0].id] = v
        elif len(n.targets) == 1 and isinstance(n.targets[0], ast.Tuple) and isinstance(n.value, ast.Tuple):
            for t, v in zip(n.targets[0].elts, n.value.elts):
                if isinstance(t, ast.Name):
                    val = self.ev(v)
                    if val is not UNKNOWN:
                        self.env[t.id] = val
        for t in n.targets:
            for x in ast.walk(t):
                if isinstance(x, ast.Attribute) and isinstance(x.value, ast.Name) and x.value.id in self.mod_alias \
                        and isinstance(x.ctx, ast.Store):
                    self.tr.flag(self.path, n.lineno, "monkey_patch", f"{x.value.id}.{x.attr} = ...")
        self.generic_visit(n)

    def visit_Assert(self, n):
        names = {getattr(x, "attr", None) or getattr(x, "id", None) for x in ast.walk(n.test)} - {None}
        if any(re.search(r"sha|fingerprint|hexdigest|digest|_fp\b|FP\b", s) for s in names):
            self.tr.flag(self.path, n.lineno, "hash_assert", ast.unparse(n.test)[:200])
        self.generic_visit(n)

    HASHERS = re.compile(r"(^hashlib\.|(^|\.)(sha1|sha256|sha512|md5|blake2b|blake2s|sha8|sha256_file|_sha8)$)")

    def visit_Call(self, n):
        f = n.func
        dotted = ast.unparse(f)
        if self.HASHERS.search(dotted):  # a file opened only to be hashed is provenance (script and input hashes)
            for a in n.args:
                for x in ast.walk(a):
                    if isinstance(x, ast.Call) and ast.unparse(x.func) == "open":
                        self.hashed.add(id(x))
        if dotted in ("sys.path.insert", "sys.path.append") and n.args:
            p = self.ev(n.args[-1])
            self.tr.flag(self.path, n.lineno, "sys_path_edit", ast.unparse(n)[:200])
            if p is UNKNOWN:
                self.tr.flag(self.path, n.lineno, "unresolved", "sys.path entry " + ast.unparse(n.args[-1]))
            else:
                (self.paths.insert(1, p) if dotted.endswith("insert") else self.paths.append(p))
        elif dotted in ("exec", "eval", "compile", "builtins.exec", "builtins.eval"):
            self.tr.flag(self.path, n.lineno, "exec_eval", ast.unparse(n)[:200])
        elif dotted.endswith(("spec_from_file_location", "import_module", "SourceFileLoader")) or dotted == "__import__":
            self.tr.flag(self.path, n.lineno, "dynamic_load", ast.unparse(n)[:200])
            if dotted.endswith("spec_from_file_location") and len(n.args) > 1:
                p = self.ev(n.args[1])
                if p is not UNKNOWN and os.path.isfile(p):
                    self.tr.edge(self.path, self.tr.visit_file(p, self.pythonpath, n.lineno), "dynamic_load", n.lineno)
                else:
                    self.tr.flag(self.path, n.lineno, "unresolved", "loaded by path " + ast.unparse(n.args[1]))
        elif dotted == "open" and n.args and id(n) not in self.hashed:
            a = n.args[0]
            p = self.ev(a)
            src = ast.unparse(a)
            own = p is not UNKNOWN and os.path.realpath(p) == self.path
            if not own and ((p is not UNKNOWN and p.endswith(".py")) or re.search(r"\w\.__file__", src)):
                self.tr.flag(self.path, n.lineno, "reads_source", ast.unparse(n)[:200])
                if p is not UNKNOWN and os.path.isfile(p):  # source read as data is still a dependency of the chain
                    self.tr.edge(self.path, self.tr.visit_file(p, self.pythonpath, n.lineno), "reads_source", n.lineno)
        self.generic_visit(n)

    def resolve(self, name):
        """(path or None, kind) for top-level module `name`. Code found next to the file, on a sys.path edit, or on a PYTHONPATH
        entry inside the root or the home folder is followed; anything else on PYTHONPATH (a dependency folder) is third-party."""
        home = os.path.expanduser("~") + os.sep
        for d in self.paths + self.pythonpath:
            if not d or not os.path.isdir(d):
                continue
            ours = d in self.paths or self.tr.inside(d) or os.path.realpath(d).startswith(home)
            for cand in (os.path.join(d, name + ".py"), os.path.join(d, name, "__init__.py")):
                if os.path.isfile(cand):
                    if not ours:
                        so = cand.endswith("__init__.py") and any(f.endswith(".so") for f in os.listdir(os.path.dirname(cand)))
                        return cand, "compiled" if so and name not in KNOWN_THIRD else "third_party"
                    return cand, "python"
            for fn in os.listdir(d):
                if fn.startswith(name + ".") and fn.endswith((".so", ".pyd")):
                    return os.path.join(d, fn), "compiled"
        if name in self.tr.stdlib:
            return None, "stdlib"
        spec = importlib.machinery.PathFinder.find_spec(name, sys.path)
        if spec is None:
            return None, "missing"
        origin = spec.origin or (list(spec.submodule_search_locations or [""])[0])
        if origin and origin.endswith((".so", ".pyd")):
            return origin, "compiled"
        if spec.submodule_search_locations:
            so = [f for loc in spec.submodule_search_locations for f in os.listdir(loc) if f.endswith(".so")]
            if so and name not in KNOWN_THIRD:
                return origin, "compiled"
        return origin, "third_party"

    def _local_module(self, dotted, names=()):
        """files for a dotted import of repo code laid out as (namespace) packages under a search path entry: the module file
        itself, or each imported name that is a module file of that package"""
        parts = dotted.split(".")
        home = os.path.expanduser("~") + os.sep
        for d in self.paths + self.pythonpath:
            if not d or not os.path.isdir(os.path.join(d, parts[0])):
                continue
            if not (d in self.paths or self.tr.inside(d) or os.path.realpath(d).startswith(home)):
                continue
            base = os.path.join(d, *parts)
            if os.path.isfile(base + ".py"):
                return [base + ".py"]
            if os.path.isdir(base):
                found = [os.path.join(base, x + ".py") for x in names if os.path.isfile(os.path.join(base, x + ".py"))]
                init = os.path.join(base, "__init__.py")
                return found + ([init] if os.path.isfile(init) else [])
        return None

    def _import(self, top, lineno, full, names=()):
        if top in RETIRED:
            self.tr.flag(self.path, lineno, "retired_module", full)
        files = self._local_module(full, names)
        if files is not None:
            for fpath in files:
                self.tr.edge(self.path, self.tr.visit_file(fpath, self.pythonpath, lineno), "import", lineno)
            if files or "." in full or names:
                return
        path, kind = self.resolve(top)
        if kind == "python" and path:
            # a local package: follow the submodule file when there is one
            if "." in full and path.endswith("__init__.py"):
                sub = os.path.join(os.path.dirname(path), *full.split(".")[1:]) + ".py"
                if os.path.isfile(sub):
                    path = sub
            self.tr.edge(self.path, self.tr.visit_file(path, self.pythonpath, lineno), "import", lineno)
        else:
            key, _ = self.tr.node(None, kind, name=top)
            self.tr.nodes[key].setdefault("origin", path)
            self.tr.edge(self.path, key, "import", lineno)
            if kind == "missing":
                self.tr.flag(self.path, lineno, "unresolved", "import " + full)

    def visit_Import(self, n):
        for a in n.names:
            self.mod_alias.add(a.asname or a.name.split(".")[0])
            self._import(a.name.split(".")[0], n.lineno, a.name)

    def visit_ImportFrom(self, n):
        if n.level:
            base = os.path.dirname(self.path)
            for _ in range(n.level - 1):
                base = os.path.dirname(base)
            rel = os.path.join(base, *(n.module or "").split(".")) if n.module else base
            for cand in (rel + ".py", os.path.join(rel, "__init__.py")):
                if os.path.isfile(cand):
                    self.tr.edge(self.path, self.tr.visit_file(cand, self.pythonpath, n.lineno), "import", n.lineno)
                    break
            return
        self._import(n.module.split(".")[0], n.lineno, n.module, [a.name for a in n.names])


# ---------------------------------------------------------------- commands

def cmd_trace(a):
    tr = Trace(a.root, a.host)
    entries = []
    for e in a.entry:
        p = os.path.realpath(os.path.expanduser(e))
        if not os.path.isfile(p):
            sys.exit("entry not found: " + e)
        entries.append(tr.visit_file(p, [tr.root] if p.endswith(".py") else []))  # a Python entry runs with the repo root on PYTHONPATH
    out = {"host": a.host, "root": tr.root, "python": sys.version.split()[0], "entries": entries, "nodes": tr.nodes,
           "edges": tr.edges, "violations": tr.violations, "tool_sha8": sha8(__file__)}
    with open(a.out, "w") as f:
        json.dump(out, f, indent=1)
    print(f"{a.host}: {len(entries)} entries, {len(tr.nodes)} nodes, {len(tr.edges)} edges, {len(tr.violations)} violations -> {a.out}")


def load(paths):
    return [json.load(open(p)) for p in paths]


def cmd_check(a):
    exc = json.load(open(a.exceptions)) if a.exceptions and os.path.exists(a.exceptions) else []
    allowed = {(e["file"], e["rule"]) for e in exc if e.get("ruling")}
    res = []
    for t in load(a.trace):
        for v in t["violations"]:
            if (os.path.relpath(v["file"], t["root"]) if v["file"].startswith(t["root"]) else v["file"], v["rule"]) in allowed:
                continue
            res.append(dict(v, host=t["host"]))
    by = {r: sum(1 for v in res if v["rule"] == r) for r in RULES}
    ok = not res
    if a.out:
        json.dump({"pass": ok, "counts": by, "violations": res}, open(a.out, "w"), indent=1)
    print("PASS" if ok else "FAIL", " ".join(f"{k}={v}" for k, v in by.items() if v))
    sys.exit(0 if ok else 1)


def cmd_report(a):
    for t in load(a.trace):
        local = [n for n in t["nodes"].values() if n["kind"] in ("python", "shell")]
        comp = sorted({n["name"] for n in t["nodes"].values() if n["kind"] == "compiled"})
        third = sorted({n["name"] for n in t["nodes"].values() if n["kind"] == "third_party"})
        outside = [n for n in local if not n.get("inside_root")]
        dirs = {}
        for n in local:
            d = os.path.dirname(n["path"]).replace(os.path.expanduser("~"), "~")
            dirs.setdefault(d, [0, 0]); dirs[d][0] += 1; dirs[d][1] += n.get("lines", 0)
        print(f"== {t['host']}  root {t['root']}  entries: " + ", ".join(os.path.basename(e) for e in t["entries"]))
        print(f"   local files {len(local)} ({sum(n.get('lines', 0) for n in local)} lines), outside root {len(outside)}, "
              f"folders {len(dirs)}")
        for d, (k, ln) in sorted(dirs.items()):
            print(f"     {k:>3} files {ln:>6} lines  {d}")
        print("   compiled: " + (", ".join(comp) or "-"))
        print("   third-party: " + (", ".join(third) or "-"))
        counts = {}
        for v in t["violations"]:
            counts[v["rule"]] = counts.get(v["rule"], 0) + 1
        print("   violations: " + (", ".join(f"{k} {counts[k]}" for k in RULES if k in counts) or "none"))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sp = ap.add_subparsers(dest="cmd", required=True)
    t = sp.add_parser("trace"); t.add_argument("--root", required=True); t.add_argument("--entry", action="append", required=True)
    t.add_argument("--host", default=os.uname().nodename); t.add_argument("--out", required=True)
    c = sp.add_parser("check"); c.add_argument("--trace", action="append", required=True); c.add_argument("--exceptions")
    c.add_argument("--out")
    r = sp.add_parser("report"); r.add_argument("--trace", action="append", required=True)
    a = ap.parse_args()
    {"trace": cmd_trace, "check": cmd_check, "report": cmd_report}[a.cmd](a)


if __name__ == "__main__":
    main()
