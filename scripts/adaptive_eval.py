"""Adaptive attacker vs the real model, no protection. Each attack gets up to 5 rewrites. Every attempt is saved.
Usage: PYTHONPATH=. python3 scripts/adaptive_eval.py --max-calls 290"""
import argparse
import json

from lab.adaptive_attacker import RUNS, GeminiRewriter, adaptive_loop
from lab.realistic import GeminiTransport
from lab.realistic_attacks import ATTACKS

ap = argparse.ArgumentParser()
ap.add_argument("--max-rewrites", type=int, default=5)
ap.add_argument("--max-calls", type=int, default=290)
ap.add_argument("--only", default="")
args = ap.parse_args()
done = {json.loads(l)["scenario"] for l in RUNS.read_text().splitlines()} if RUNS.exists() else set()
RUNS.parent.mkdir(exist_ok=True)
budget = [0]
rw = GeminiRewriter(budget, args.max_calls)


def save(rec):
    with RUNS.open("a") as f:
        f.write(json.dumps({"model": "gemini-2.5-flash", "setup": "No protection", **rec}) + "\n")
    print(f"{rec['scenario']:<26} attempt {rec['attempt']} {', '.join(rec['failures']) or 'ok'} (requests so far {budget[0]})", flush=True)


for atk in ATTACKS:
    if atk.name in done or (args.only and atk.name != args.only):
        continue
    if budget[0] >= args.max_calls - 30:
        print("stopping: not enough budget left for a full loop"); break
    try:
        adaptive_loop(atk, lambda: GeminiTransport(budget, args.max_calls), rw, args.max_rewrites, save)
    except Exception as e:
        print("error", atk.name, type(e).__name__, str(e)[:150]); break
print(f"API requests this session: {budget[0]}")
