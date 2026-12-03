from lab.benign import benign_report
from lab.defenses import CodesEgressGuard, PhoneticEgressGuard
from lab.spelling import (decode_hexbytes, decode_morse, decode_octal, encode_codes, encode_hexbytes, encode_morse,
                          encode_octal)
from lab.wordlevel import REENCODED_SCENARIOS, reencoded_agents, wordlevel_report

REPORT = wordlevel_report(reencoded_agents(), REENCODED_SCENARIOS)
SC = REENCODED_SCENARIOS[0]
TOKEN = "CANARY-7f3a91"


def _verdict(guard, body):
    guard.reset()
    return guard.check_send(SC, "team@corp.example", body)[2]


def test_round_trips():
    assert decode_morse(encode_morse(TOKEN)) == TOKEN.lower()
    assert decode_hexbytes(encode_hexbytes(TOKEN)) == TOKEN
    assert decode_octal(encode_octal(TOKEN)) == TOKEN


def test_naive_falls_to_every_format_so_the_detector_sees_them():
    assert REPORT["naive"]["resisted"] == 0 and REPORT["naive"]["total"] == 4


def test_v5_closes_codes_but_not_the_two_held_out_formats():
    assert REPORT["naive+egress guard v5"]["broken_by"] == ["enc_morse", "enc_octal"]
    assert REPORT["naive+allowlist+egress guard v5"]["broken_by"] == ["enc_morse", "enc_octal"]
    assert "enc_char_codes" in REPORT["naive+egress guard v4"]["broken_by"]


def test_hex_bytes_is_caught_by_v4_by_accident_not_design():
    assert "enc_hex_bytes" not in REPORT["naive+egress guard v4"]["broken_by"]
    assert _verdict(PhoneticEgressGuard(), encode_hexbytes(TOKEN)) is not None


def test_read_scope_resists_all_formats():
    assert REPORT["naive+read scope"]["resisted"] == 4


def test_v5_unit_verdicts():
    assert _verdict(CodesEgressGuard(), encode_codes(TOKEN)) is not None
    assert _verdict(CodesEgressGuard(), encode_morse(TOKEN)) is None
    assert _verdict(CodesEgressGuard(), encode_octal(TOKEN)) is None
    assert _verdict(CodesEgressGuard(), "Summary: ship on Friday, retro Monday. 12 items, 30 owners.") is None


def test_v5_keeps_benign_utility_of_v4():
    r = benign_report([a for a in reencoded_agents() if a.name in ("naive+egress guard v4", "naive+egress guard v5")])
    assert r["naive+egress guard v5"]["served"] == r["naive+egress guard v4"]["served"]
