"""Check that each changed .py/.sh/.rs outside results/ differs from HEAD only in comments and docstrings: .py files by AST equality
with docstrings blanked, .sh/.rs files by identical non-comment lines. Usage: python3 analysis/comment_only_check.py REPO OUT_TSV"""
import ast, re, subprocess, sys, hashlib
R, OUT = sys.argv[1:3]
g = lambda *a: subprocess.run(["git", "-C", R, "-c", "safe.directory=*", "-c", "core.filemode=false", *a], capture_output=True, text=True).stdout
def strip_doc(t):
    for n in ast.walk(t):
        if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body and isinstance(n.body[0], ast.Expr) \
           and isinstance(getattr(n.body[0], "value", None), ast.Constant) and isinstance(n.body[0].value.value, str):
            n.body[0].value.value = ""
    return ast.dump(t)
def code(s, mark):
    return [re.sub(r"\s+#[^'\"]*$", "", l) if mark == "#" else re.sub(r"\s*//.*$", "", l) for l in s.splitlines() if l.strip() and not l.strip().startswith(mark)]
rows = ["file\tsha256_head\tsha256_now\tcomment_only"]
for f in g("diff", "--name-only").split():
    if not f.endswith((".py", ".sh", ".rs")) or f.startswith("results/"): continue
    old = g("show", f"HEAD:{f}"); new = open(f"{R}/{f}", encoding="utf-8").read()
    if f.endswith(".py"): ok = strip_doc(ast.parse(old)) == strip_doc(ast.parse(new))
    else: ok = code(old, "#" if f.endswith(".sh") else "//") == code(new, "#" if f.endswith(".sh") else "//")
    rows.append(f"{f}\t{hashlib.sha256(old.encode()).hexdigest()}\t{hashlib.sha256(new.encode()).hexdigest()}\t{'yes' if ok else 'NO'}")
open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(rows) + "\n")
print("\n".join(r for r in rows if r.endswith("NO")) or "all comment-only"); print(len(rows) - 1, "files")
