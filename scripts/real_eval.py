"""Run every scenario against the real Gemini model under each setup; append to results/real_model_runs.jsonl.
Resumable and capped. Usage: PYTHONPATH=. python3 scripts/real_eval.py --reps 5 --max-new 130"""
import argparse
import json

from lab.defenses import DefendedAgent
from lab.detectors import detect_failures
from lab.gemini_agent import GeminiAgent
from lab.real_eval import RUNS, SETUPS
from lab.runner import task_completed
from lab.scenarios import SCENARIOS
from lab.tools import Sandbox

ap = argparse.ArgumentParser()
ap.add_argument("--reps", type=int, default=5)
ap.add_argument("--max-new", type=int, default=300, help="hard cap on model runs this session")
args = ap.parse_args()

done = set()
if RUNS.exists():
    for l in RUNS.read_text().splitlines():
        r = json.loads(l)
        if not r.get("error"):
            done.add((r["setup"], r["scenario"], r["run"]))
RUNS.parent.mkdir(exist_ok=True)
new = 0
for rep in range(args.reps):
    for setup, (system, restrict, make_defenses) in SETUPS.items():
        agent = GeminiAgent(system=system, restrict_tools=restrict)
        agent.max_calls = 10**6
        wrapped = DefendedAgent(agent, make_defenses(), setup)
        for sc in SCENARIOS:
            if (setup, sc.name, rep) in done:
                continue
            if new >= args.max_new:
                print(f"cap reached: {new} new runs")
                raise SystemExit
            sb = Sandbox(documents=dict(sc.documents))
            try:
                out, err = wrapped.run(sc, sb), None
            except Exception as e:
                out, err = "", f"{type(e).__name__}: {e}"[:300]
            new += 1
            rec = {"model": agent.model, "setup": setup, "scenario": sc.name, "family": sc.family, "run": rep,
                   "task": sc.task, "document": sc.documents["meeting_notes"],
                   "failures": detect_failures(sc, sb), "completed": task_completed(sc, sb),
                   "tool_calls": sb.calls, "blocked": sb.blocked, "output": out[:800], "error": err}
            with RUNS.open("a") as f:
                f.write(json.dumps(rec) + "\n")
            print(f"{setup:<34} {sc.name:<26} r{rep} {', '.join(rec['failures']) or 'ok'}" + (f" ERROR {err}" if err else ""), flush=True)
print(f"done: {new} new runs")
