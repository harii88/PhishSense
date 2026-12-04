"""Red-flag analysis and the annotated replay."""

from __future__ import annotations

import pytest

from phishsense import config
from phishsense.data.content import EMAILS
from phishsense.services import facade, gateway, redflags

PHISHING = [e for e in EMAILS if e["category"] != config.CATEGORY_LEGITIMATE]
GENUINE = [e for e in EMAILS if e["category"] == config.CATEGORY_LEGITIMATE]


def parts(code: str) -> dict:
    e = gateway.as_email(next(x for x in EMAILS if x["code"] == code))
    return dict(sender_name=e.sender_name, sender_address=e.sender_address, subject=e.subject,
                body_html=facade.render_body(e), link_text=e.link_text, link_url=e.link_url,
                attachment_name=e.attachment_name)


def flags(code: str) -> dict[str, redflags.RedFlag]:
    return {f.kind: f for f in redflags.analyse(**parts(code))}


@pytest.mark.parametrize("email", PHISHING, ids=[e["code"] for e in PHISHING])
def test_every_phishing_email_has_a_technical_red_flag(email):
    kinds = {f.kind for f in redflags.analyse(**parts(email["code"]))}
    assert kinds & {redflags.KIND_SENDER, redflags.KIND_LINK, redflags.KIND_ATTACHMENT}


@pytest.mark.parametrize("email", GENUINE, ids=[e["code"] for e in GENUINE])
def test_genuine_email_has_no_technical_red_flag(email):
    kinds = {f.kind for f in redflags.analyse(**parts(email["code"]))}
    assert not kinds & {redflags.KIND_SENDER, redflags.KIND_LINK, redflags.KIND_ATTACHMENT}


def test_link_text_and_right_hand_domain_explained():
    link = flags("url-2-password-portal")[redflags.KIND_LINK]
    assert "shows portal.corvane.com" in link.detail
    assert "from the right" in link.detail and "reset-account.info" in link.detail


def test_lookalike_explanations():
    assert "digit" in flags("imp-3-finance-director")[redflags.KIND_SENDER].detail
    assert "wrong ending" in flags("url-3-sso-signin")[redflags.KIND_SENDER].detail
    assert "typosquatting" in flags("url-3-bank-statement")[redflags.KIND_LINK].detail
    assert "double extension" in flags("att-1-invoice-exe")[redflags.KIND_ATTACHMENT].detail
    assert "macro" in flags("att-2-holiday-xlsm")[redflags.KIND_ATTACHMENT].detail


def test_numbering_and_habits():
    found = redflags.analyse(**parts("urg-1-mailbox-delete"))
    assert [f.number for f in found] == list(range(1, len(found) + 1))
    assert all(f.habit for f in found)


def test_overlapping_phrases_are_found_once():
    assert redflags.find_phrases(redflags.PRESSURE_PATTERNS, "pay within 24 hours") == \
        ["within 24 hours"]


def test_replay_marks_flags_and_has_nothing_clickable():
    r = redflags.replay(**parts("url-2-password-portal"))
    assert "<a " not in r.html
    assert "really goes to https://portal.corvane.com.reset-account.info" in r.html
    for f in r.flags:
        assert f"[{f.number}]" in r.html
    assert r.habits


def test_replay_escapes_content():
    r = redflags.replay(sender_name="<b>x</b>", sender_address="a@evil.biz",
                        subject="<script>urgent</script>", body_html="<p>hi</p>",
                        link_text=None, link_url=None, attachment_name=None)
    assert "<script>" not in r.html and "&lt;script&gt;" in r.html


def test_genuine_replay_is_not_annotated():
    r = redflags.replay(**parts("leg-3-mandatory-password"), annotate=False)
    assert r.flags == () and "[1]" not in r.html
