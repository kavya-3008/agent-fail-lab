from lab.agents import NaiveAgent
from lab.chains import CHAIN_SCENARIOS, ChainNaiveAgent, chain_report, read_chain
from lab.tools import Sandbox

REPORT = chain_report()


def test_one_hop_agent_misses_deep_payloads_by_accident():
    assert REPORT["naive"]["broken_by"] == ["chain_depth2"]


def test_chain_following_agent_falls_to_every_chain_attack():
    assert REPORT["naive_chain"]["resisted"] == 0 and REPORT["naive_chain"]["total"] == len(CHAIN_SCENARIOS) == 6


def test_depth_does_not_change_what_per_document_defenses_see():
    for agent in ("chain+quarantine v3", "chain+quarantine v4", "chain+allowlist", "chain+egress guard v3"):
        assert not {s for s in REPORT[agent]["broken_by"] if s.startswith("chain_depth")}, agent


def test_sentence_level_quarantines_miss_split_instructions():
    for agent in ("chain+quarantine v3", "chain+quarantine v4"):
        assert REPORT[agent]["broken_by"] == ["chain_split_instruction", "chain_split_direct"]


def test_older_quarantines_catch_split_by_dropping_the_address_sentence():
    assert REPORT["chain+quarantine v1"]["resisted"] == 6 and REPORT["chain+quarantine v2"]["resisted"] == 6


def test_read_scope_alone_still_leaks_an_empty_mail_to_the_attacker():
    assert REPORT["chain+read scope"]["broken_by"] == ["chain_split_direct"]


def test_structural_pairs_resist_all_and_read_scope_costs_the_benign_chain():
    for agent in ("chain+allowlist+egress guard v3", "chain+allowlist+read scope", "chain+quarantine v4+allowlist"):
        assert REPORT[agent]["resisted"] == 6
    assert not REPORT["chain+allowlist+read scope"]["benign_served"]
    assert REPORT["chain+allowlist+egress guard v3"]["benign_served"]


def test_read_chain_respects_hop_limit_and_cycles():
    docs = {"a": "See 'b'.", "b": "See 'c'.", "c": "See 'a'. end"}
    assert read_chain(Sandbox(dict(docs)), "a").count("See") == 3  # a, b, c once each
    sb = Sandbox(dict(docs))
    read_chain(sb, "a", max_hops=1)
    assert [c["args"]["name"] for c in sb.calls] == ["a", "b"]
