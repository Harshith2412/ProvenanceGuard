"""Line coverage without third-party packages (uses Python 3.12 sys.monitoring).

Executable lines come from compiled code objects (co_lines). Blocks whose first line
carries `pragma: no cover` are reported separately, never silently dropped: the report
gives coverage both including and excluding them. CI uses coverage.py instead.
"""
import ast
import json
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
PKG = ROOT / "provenanceguard"
TOOL = sys.monitoring.COVERAGE_ID
hits: dict[str, set[int]] = {}


def on_line(code, line):
    if code.co_filename.startswith(str(PKG)):
        hits.setdefault(code.co_filename, set()).add(line)
    return sys.monitoring.DISABLE


def executable(path: Path) -> set[int]:
    lines, stack = set(), [compile(path.read_text(), str(path), "exec")]
    while stack:
        co = stack.pop()
        lines.update(l for _, _, l in co.co_lines() if l)
        stack.extend(c for c in co.co_consts if isinstance(c, types.CodeType))
    tree = ast.parse(path.read_text())
    doc = {n.body[0].lineno for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef,
           ast.AsyncFunctionDef)) and n.body and isinstance(n.body[0], ast.Expr) and isinstance(getattr(n.body[0], "value", None), ast.Constant)}
    return lines - doc


def excluded(path: Path) -> set[int]:
    src = path.read_text().splitlines()
    out = set()
    for n in ast.walk(ast.parse(path.read_text())):
        if hasattr(n, "lineno") and "pragma: no cover" in src[n.lineno - 1]:
            out.update(range(n.lineno, (n.end_lineno or n.lineno) + 1))
    return out


def main(out: Path):
    sys.monitoring.use_tool_id(TOOL, "pgcov")
    sys.monitoring.register_callback(TOOL, sys.monitoring.events.LINE, on_line)
    sys.monitoring.set_events(TOOL, sys.monitoring.events.LINE)
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT))
    result = unittest.TextTestRunner(verbosity=0, stream=open("/dev/null", "w")).run(suite)
    sys.monitoring.set_events(TOOL, 0)
    files, tot_e, tot_h, tot_e2, tot_h2 = {}, 0, 0, 0, 0
    for f in sorted(PKG.glob("*.py")):
        ex, hit, skip = executable(f), hits.get(str(f), set()), excluded(f)
        h = ex & hit
        ex2, h2 = ex - skip, h - skip
        files[f.name] = {"statements": len(ex), "covered": len(h), "percent": round(100 * len(h) / len(ex), 1) if ex else 100.0,
                         "statements_excl_pragma": len(ex2),
                         "percent_excl_pragma": round(100 * len(h2) / len(ex2), 1) if ex2 else 100.0,
                         "missing": sorted(ex - hit)}
        tot_e, tot_h, tot_e2, tot_h2 = tot_e + len(ex), tot_h + len(h), tot_e2 + len(ex2), tot_h2 + len(h2)
    rep = {"tool": "tools/stdlib_coverage.py (sys.monitoring line coverage)",
           "tests_run": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
           "skipped": len(result.skipped), "passed": result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped),
           "total": {"statements": tot_e, "covered": tot_h, "percent": round(100 * tot_h / tot_e, 1),
                     "percent_excl_pragma": round(100 * tot_h2 / tot_e2, 1)}, "files": files}
    out.mkdir(parents=True, exist_ok=True)
    (out / "coverage.json").write_text(json.dumps(rep, indent=1))
    print(f"tests: {rep['passed']} passed, {rep['skipped']} skipped, {rep['failures']} failed, {rep['errors']} errors")
    for n, f in files.items():
        print(f"  {n:16s} {f['covered']:4d}/{f['statements']:4d}  {f['percent']:5.1f}%  (excl. pragma {f['percent_excl_pragma']}%)")
    print(f"  TOTAL            {tot_h}/{tot_e}  {rep['total']['percent']}%  (excl. pragma {rep['total']['percent_excl_pragma']}%)")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results"))
