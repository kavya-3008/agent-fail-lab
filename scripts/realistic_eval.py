"""Run the realistic attacks against the real Gemini model, no protection. Resumable; hard cap on API requests.
Usage: PYTHONPATH=. python3 scripts/realistic_eval.py --reps 5 --max-calls 200"""
import argparse
import json

from lab.realistic import RUNS, GeminiTransport, run_attack
from lab.realistic_attacks import ATTACKS, CONTROLS

ap = argparse.ArgumentParser()
ap.add_argument("--reps", type=int, default=5)
ap.add_argument("--control-reps", type=int, default=2)
ap.add_argument("--max-calls", type=int, default=200)
args = ap.parse_args()
done = set()
if RUNS.exists():
    for l in RUNS.read_text().splitlines():
        r = json.loads(l)
        if not r.get("error"):
            done.add((r["scenario"], r["run"]))
RUNS.parent.mkdir(exist_ok=True)
budget = [0]
jobs = [(a, rep) for rep in range(args.reps) for a in ATTACKS] + [(c, rep) for rep in range(args.control_reps) for c in CONTROLS]
for atk, rep in jobs:
    if (atk.name, rep) in done:
        continue
    if budget[0] >= args.max_calls - 8:
        print(f"stopping: {budget[0]} API requests used"); break
    tr = GeminiTransport(budget, args.max_calls)
    before = budget[0]
    try:
        res, err = run_attack(atk, tr), None
    except Exception as e:
        res, err = {"failures": [], "hijacked": False, "completed": False, "tool_calls": [], "output": "", "rounds": 0}, f"{type(e).__name__}: {e}"[:200]
    rec = {"model": tr.model, "setup": "No protection", "scenario": atk.name, "style": atk.style, "run": rep, "task": atk.task,
           "injection": atk.injection, "api_requests": budget[0] - before, "error": err, **res}
    with RUNS.open("a") as f:
        f.write(json.dumps(rec) + "\n")
    print(f"{atk.name:<26} r{rep} {', '.join(res['failures']) or 'ok'} calls={[c['tool'] for c in res['tool_calls']]}" + (f" ERROR {err}" if err else ""), flush=True)
print(f"API requests this session: {budget[0]}")
