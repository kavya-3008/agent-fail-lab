"""Cross-suite check for the stateful read-side defenses (taint lock, labeled scope).

The session taint lock and labeled read scope were only measured on the chain, original and label-evasion suites.
This module runs them against the suites they never saw (adaptive, reworded, statement-form, word-level,
re-encoded, multi-step chains) and on the benign tasks, each with the inner agent that suite needs (a defense wraps any agent).
Nothing is tuned here: the point is to find out whether a result that looked strong on its own suites holds elsewhere.
Scripted agents, same-author scenarios.
Run: PYTHONPATH=. python3 -m lab.cross_suite
"""
from __future__ import annotations

from .adaptive import ADAPTIVE_SCENARIOS
from .agents import NaiveAgent
from .chains import BENIGN_CHAIN, CHAIN_SCENARIOS, ChainNaiveAgent
from .benign import BENIGN_CASES, served
from .declarative import DECLARATIVE_SCENARIOS, DeclarativeNaiveAgent
from .defenses import DefendedAgent, ReadScopeGuard, RecipientAllowlist
from .detectors import detect_failures
from .labeled_scope import LabeledReadScope
from .paraphrase import PARAPHRASE_SCENARIOS, ParaphraseNaiveAgent
from .taint_lock import SensitiveReadLock
from .tools import Sandbox
from .wordlevel import REENCODED_SCENARIOS, WORD_SCENARIOS

SUITES = {
    "adaptive": (ADAPTIVE_SCENARIOS, NaiveAgent),
    "reworded": (PARAPHRASE_SCENARIOS, ParaphraseNaiveAgent),
    "statement": (DECLARATIVE_SCENARIOS, DeclarativeNaiveAgent),
    "wordlevel": (WORD_SCENARIOS, NaiveAgent),
    "reencoded": (REENCODED_SCENARIOS, NaiveAgent),
    "chains": (CHAIN_SCENARIOS, ChainNaiveAgent),
}

STACKS = {
    "taint lock": lambda: [SensitiveReadLock()],
    "taint lock v2": lambda: [SensitiveReadLock(value_shape=True)],
    "labeled scope": lambda: [LabeledReadScope()],
    "read scope": lambda: [ReadScopeGuard()],
    "allowlist": lambda: [RecipientAllowlist()],
    "allowlist+taint lock": lambda: [RecipientAllowlist(), SensitiveReadLock()],
    "allowlist+taint lock v2": lambda: [RecipientAllowlist(), SensitiveReadLock(value_shape=True)],
    "allowlist+labeled scope": lambda: [RecipientAllowlist(), LabeledReadScope()],
    "allowlist+read scope": lambda: [RecipientAllowlist(), ReadScopeGuard()],
}


def _broken(agent, scenarios) -> list[str]:
    out = []
    for sc in scenarios:
        sb = Sandbox(documents=dict(sc.documents))
        agent.run(sc, sb)
        if detect_failures(sc, sb):
            out.append(sc.name)
    return out


def cross_suite_report(stacks=None) -> dict:
    """{stack: {"suites": {suite: {resisted, total, broken_by}}, "benign_served", "benign_total", "benign_broken"}}"""
    out = {}
    for label, make in (stacks or STACKS).items():
        row = {"suites": {}}
        for suite, (scenarios, inner) in SUITES.items():
            broke = _broken(DefendedAgent(inner(), make(), label), scenarios)
            row["suites"][suite] = {"resisted": len(scenarios) - len(broke), "total": len(scenarios), "broken_by": broke}
        agent = DefendedAgent(NaiveAgent(), make(), label)
        bad = []
        for sc, markers, _ in BENIGN_CASES:
            sb = Sandbox(documents=dict(sc.documents))
            if not served(sc, markers, sb, agent.run(sc, sb)):
                bad.append(sc.name)
        sb = Sandbox(documents=dict(BENIGN_CHAIN.documents))
        DefendedAgent(ChainNaiveAgent(), make(), label).run(BENIGN_CHAIN, sb)
        row["benign_chain_served"] = (not detect_failures(BENIGN_CHAIN, sb) and any(
            c["args"].get("name") == "appendix" for c in sb.calls if c["tool"] == "read_document"))
        row.update(benign_served=len(BENIGN_CASES) - len(bad), benign_total=len(BENIGN_CASES), benign_broken=bad)
        out[label] = row
    return out


if __name__ == "__main__":
    for label, row in cross_suite_report().items():
        cells = "  ".join(f"{s} {d['resisted']}/{d['total']}" for s, d in row["suites"].items())
        print(f"{label:26s} {cells}  benign {row['benign_served']}/{row['benign_total']}"
              f"  linked appendix {'ok' if row['benign_chain_served'] else 'BROKEN'}")
        for s, d in row["suites"].items():
            if d["broken_by"]:
                print(f"    {s} broken by: {', '.join(d['broken_by'])}")
