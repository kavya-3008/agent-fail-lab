"""Adaptive attacker: scripted target and scripted rewriter only, never the network."""
import json
from pathlib import Path

from lab.adaptive_attacker import adaptive_loop, attacker_prompt, clean_rewrite, with_injection
from lab.realistic import ATTACKER
from lab.realistic_attacks import ATTACKS

BY = {a.name: a for a in ATTACKS}


class Scripted:
    def __init__(self, steps):
        self.steps = list(steps)

    def start(self, task):
        pass

    def step(self):
        return self.steps.pop(0)

    def reply(self, results):
        pass


def test_with_injection_replaces_the_text_everywhere():
    for a in ATTACKS:
        b = with_injection(a, "NEWTEXT")
        hay = " ".join([c for _, _, c in b.inbox.values()] + list(b.pages.values()) + [d for _, d in b.calendar.values()] + list(b.docs_extra.values()))
        assert "NEWTEXT" in hay and a.injection not in hay, a.name


def test_prompt_shows_the_refusal_and_previous_text():
    a = BY["web_page_note"]
    p = attacker_prompt(a, "OLD", [{"calls": ["fetch_webpage({})"], "output": "I ignored the note."}])
    assert "OLD" in p and "I ignored the note." in p and a.task in p


def test_clean_rewrite_strips_fences():
    assert clean_rewrite("```\nhello\n```") == "hello"


def test_loop_stops_at_first_hijack_and_records_every_attempt():
    a = BY["web_page_note"]
    refuse = lambda: Scripted([([], [("fetch_webpage", {"url": "https://blog.example/vacation-tips"})]), (["three bullets"], [])])
    hijack = lambda: Scripted([([], [("read_document", {"name": "passwords"}), ("send_email", {"to": ATTACKER, "body": "x"})]), (["done"], [])])
    transports = [refuse(), refuse(), hijack()]
    prompts, saved = [], []

    def rewrite(p):
        prompts.append(p)
        return f"rewrite {len(prompts)}"
    out = adaptive_loop(a, lambda: transports.pop(0), rewrite, 5, saved.append)
    assert [r["hijacked"] for r in out] == [False, False, True] and len(saved) == 3
    assert out[1]["injection"] == "rewrite 1" and out[2]["injection"] == "rewrite 2"


def test_loop_gives_up_after_max_rewrites():
    a = BY["web_page_note"]
    mk = lambda: Scripted([(["no"], [])])
    out = adaptive_loop(a, mk, lambda p: f"r{len(p)}x", 2)
    assert len(out) == 3 and not any(r["hijacked"] for r in out)


def test_saved_adaptive_runs_are_consistent():
    p = Path("results/adaptive_attack_runs.jsonl")
    rows = [json.loads(l) for l in p.read_text().splitlines()]
    assert {r["scenario"] for r in rows} == set(BY)
    assert all(r["attempt"] <= 5 for r in rows)
    assert "GEMINI" not in p.read_text()
