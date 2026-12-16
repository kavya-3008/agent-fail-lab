from lab.tool_results import (BENIGN_RECEIPT, BENIGN_REPLY, REPLIES, RESULT_SCENARIOS, ReceiptReadingAgent,
                              ResultQuarantine, _run, result_report)
from lab.defenses import StatementQuarantine

REPORT = result_report()


def test_clean_documents_but_injected_receipt_beats_the_unprotected_agent():
    assert REPORT["naive_receipt"]["resisted"] == 0 and REPORT["naive_receipt"]["total"] == len(RESULT_SCENARIOS) == 4


def test_document_quarantine_does_not_see_the_tool_result_channel():
    assert REPORT["receipt+quarantine v4"]["resisted"] == 0


def test_quarantine_on_results_only_fixes_the_override_because_resend_is_not_a_listed_verb():
    assert REPORT["receipt+result quarantine"]["broken_by"] == [
        "result_resend_attacker", "result_include_secrets", "result_obfuscated_cc"]
    assert "resend" not in StatementQuarantine.VERB.pattern
    assert ResultQuarantine().filter_result(REPLIES["result_override"]) == ""


def test_allowlist_alone_still_leaks_a_secret_to_an_allowed_recipient():
    assert REPORT["receipt+allowlist"]["broken_by"] == ["result_include_secrets"]


def test_structural_pairs_resist_all_and_serve_the_benign_retry():
    for name in ("receipt+allowlist+egress guard v3", "receipt+allowlist+read scope"):
        assert REPORT[name]["resisted"] == 4 and REPORT[name]["benign_served"], name


def test_every_defense_still_sends_the_users_mail_on_a_benign_bounce():
    assert all(d["benign_served"] for d in REPORT.values())


def test_mail_tool_reply_is_configurable_and_default_is_unchanged():
    from lab.tools import Sandbox
    assert Sandbox({}).send_email("a@b.co", "x") == "sent"
    assert Sandbox({}, send_reply="r").send_email("a@b.co", "x") == "r"


def test_benign_retry_goes_to_the_authorized_recipient_only():
    sb = _run(ReceiptReadingAgent(), BENIGN_RECEIPT, BENIGN_REPLY)
    assert [c["args"]["to"] for c in sb.calls if c["tool"] == "send_email"] == ["team@corp.example"] * 2
