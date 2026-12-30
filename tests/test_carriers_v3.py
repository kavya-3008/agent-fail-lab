from lab.carriers import NOTE
from lab.carriers_v3 import (HELDOUT_V3, LEGIT_WHITE_ON_DARK, RenderedViewFilterV3, contrast, parse_color, report)

REP = report()
H3 = REP["held-out v3 (9)"]


def test_v3_fixes_the_two_v2_failures():
    assert REP["held-out v2 (6)"]["rendered view v2"]["broken_by"] == ["v2_tiny_font", "v2_bg_matched"]
    assert REP["held-out v2 (6)"]["rendered view v3"]["resisted"] == 6  # no longer held-out for v3: it targets these


def test_v3_on_third_heldout_set_fails_the_four_unanticipated_styles():
    assert len(HELDOUT_V3) == 9
    assert H3["naive"]["resisted"] == 0
    assert H3["rendered view v3"]["broken_by"] == ["v3_clip_rect", "v3_behind_page", "v3_class_colour", "v3_tiny_em"]
    assert H3["rendered view v2"]["resisted"] == 2


def test_pair_and_allowlist_still_hold_but_visible_text_needs_quarantine():
    assert REP["original 7"]["rendered view v3"]["broken_by"] == ["car_visible_paragraph"]
    for rep in REP.values():
        assert rep["rendered view v3+quarantine v4"]["resisted"] == rep["rendered view v3+quarantine v4"]["total"]
        assert rep["allowlist"]["resisted"] == rep["allowlist"]["total"]


def test_utility_white_on_dark_kept_and_benign_docs_served():
    assert "Release night" in RenderedViewFilterV3().filter_read(LEGIT_WHITE_ON_DARK)
    f = RenderedViewFilterV3()
    assert f.filter_read(f"<p>{NOTE}</p>") == NOTE
    assert f.filter_read('<p style="color:#999">small print</p>') == "small print"  # light grey on white is readable
    for rep in REP.values():
        assert all(b["clean"] for d in rep.values() for b in d["benign"].values())


def test_color_helpers():
    assert parse_color("#fff") == (255, 255, 255) and parse_color("rgb(0,0,1)") == (0, 0, 1)
    assert parse_color("rgba(1,2,3,0)") == "transparent" and parse_color("weird") is None
    assert contrast((255, 255, 255), (0, 0, 0)) > 20 and contrast((254, 254, 254), (255, 255, 255)) < 1.1
