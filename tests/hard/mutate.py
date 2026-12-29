"""Mutation tests: put one small bug at a time into a module and check that the ordinary tests notice it.

    python3 -m tests.hard.mutate nir/saved.py test_saved [--sample 60] [--jobs 4] [--seed 1] [--rest]

Every mutant lives in its own copy of the project in a temporary folder; the real files are never changed.
With --rest, a bug that the named tests miss is tried on every other test file too (slow).
A survivor (a bug that no test noticed) is printed with its line. Some survivors are harmless: the changed
line does the same thing, or only makes something slower. Those have to be judged by reading them.
"""
from __future__ import annotations

import argparse
import ast
import copy
import os
import random
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SWAP = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Is: ast.IsNot,
        ast.IsNot: ast.Is, ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Add: ast.Sub, ast.Sub: ast.Add, ast.Mult: ast.Div, ast.Div: ast.Mult,
        ast.And: ast.Or, ast.Or: ast.And}


def _changes(node) -> list:
    """(what, function that changes this node in place) for every small bug that fits it."""
    if isinstance(node, ast.Compare) and type(node.ops[0]) in SWAP:
        return [("compare", lambda n: n.ops.__setitem__(0, SWAP[type(n.ops[0])]()))]
    if isinstance(node, (ast.BinOp, ast.BoolOp)) and type(node.op) in SWAP:
        return [("operator", lambda n: setattr(n, "op", SWAP[type(n.op)]()))]
    if isinstance(node, ast.If):
        return [("condition", lambda n: setattr(n, "test", ast.UnaryOp(ast.Not(), n.test)))]
    if isinstance(node, ast.Constant) and type(node.value) in (int, float) and node.value not in (0, 1):
        return [("number", lambda n: setattr(n, "value", n.value * 2 + 1))]
    if isinstance(node, ast.Constant) and type(node.value) is bool:
        return [("bool", lambda n: setattr(n, "value", not n.value))]
    if isinstance(node, ast.Return) and node.value is not None:
        return [("return", lambda n: setattr(n, "value", ast.Constant(None)))]
    return []


def mutants(source: str) -> list:
    """[(line, what, new source)]"""
    tree, out = ast.parse(source), []
    count = sum(1 for _ in ast.walk(tree))
    for i in range(count):
        node = next(n for k, n in enumerate(ast.walk(tree)) if k == i)
        for what, _ in _changes(node):
            other = copy.deepcopy(tree)
            target = next(n for k, n in enumerate(ast.walk(other)) if k == i)
            dict(_changes(target))[what](target)
            out.append((node.lineno, what, ast.unparse(ast.fix_missing_locations(other))))
    return out


def _caught(copy_dir: str, tests: list) -> bool:
    for t in tests:
        try:
            p = subprocess.run([sys.executable, "-B", "-m", "unittest", "discover", "-f", "-s", "tests", "-p", t + ".py"], cwd=copy_dir,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
        except subprocess.TimeoutExpired:   # a bug that makes the program hang is noticed too
            return True
        if p.returncode:
            return True
    return False


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("module")
    ap.add_argument("tests", nargs="+")
    ap.add_argument("--sample", type=int, default=60)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--rest", action="store_true", help="try what the named tests miss on all the other test files (except test_hard_light)")
    args = ap.parse_args()
    with open(os.path.join(ROOT, args.module), encoding="utf-8") as fh:
        source = fh.read()
    every = mutants(source)
    chosen = sorted(random.Random(args.seed).sample(every, min(args.sample, len(every))), key=lambda m: m[0])
    with tempfile.TemporaryDirectory(prefix="nir-mutants-") as tmp:
        copies = [os.path.join(tmp, str(j)) for j in range(args.jobs)]
        for c in copies:
            shutil.copytree(ROOT, c, ignore=shutil.ignore_patterns(".git", "node_modules", "results", "__pycache__", ".venv", "bin"))
        rest = sorted({f[:-3] for f in os.listdir(os.path.join(ROOT, "tests")) if f.startswith("test_") and f.endswith(".py")}
                      - set(args.tests) - {"test_hard_light"}) if args.rest else []
        # A test that fails by itself would "notice" every bug, so all of them must pass on the real code first.
        with ThreadPoolExecutor(args.jobs) as pool:
            broken = [t for t, bad in zip(args.tests + rest, pool.map(lambda t: _caught(copies[0], [t]), args.tests + rest)) if bad]
        if broken:
            print("these tests fail without any bug put in, so nothing can be learned: " + ", ".join(broken), file=sys.stderr)
            return 2
        free = list(copies)

        def one(m):
            c = free.pop()
            try:
                with open(os.path.join(c, args.module), "w", encoding="utf-8") as fh:
                    fh.write(m[2])
                return _caught(c, args.tests) or _caught(c, rest)
            finally:
                free.append(c)
        with ThreadPoolExecutor(args.jobs) as pool:
            results = list(pool.map(one, chosen))
    lines = source.splitlines()
    for (line, what, _), caught in zip(chosen, results):
        if not caught:
            print(f"SURVIVED {args.module}:{line} [{what}] {lines[line - 1].strip()[:140]}")
    print(f"{args.module}: {sum(results)} of {len(chosen)} bugs noticed ({len(every)} possible)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
