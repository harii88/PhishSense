"""The mail gateway: verdicts, the threat feed, the report-fed blocklist and
the Spam folder."""

from __future__ import annotations

import random

import pytest
from sqlalchemy import func, select

from phishsense import config
from phishsense.data.content import EMAILS, SPAM_EMAILS, is_trusted_host
from phishsense.data.models import BlockedDomain, Email
from phishsense.data.seed import seed_content
from phishsense.services import facade, gateway, pipeline, simulation
from tests.helpers import Clock, make_trainee, play_vigilant

FEED = {d: config.BLOCK_SOURCE_FEED for d in gateway.threat_feed_domains()}


def email(code: str):
    return gateway.as_email(next(e for e in EMAILS if e["code"] == code))


# ------------------------------------------------------------------ pure
def test_registrable_domain_reads_from_the_right():
    assert gateway.registrable_domain("portal.corvane.com.reset-account.info") == \
        "reset-account.info"
    assert gateway.sender_domain("Ann <ann@mail.corvane.com>") == "corvane.com"
    assert gateway.link_domain("https://sso.corvane.co/x") == "corvane.co"
    assert gateway.registrable_domain(None) is None


def test_threat_feed_is_separate_from_the_training_catalogue():
    assert FEED and not any(is_trusted_host(d) for d in FEED)
    for e in EMAILS:
        assert not set(gateway.untrusted_domains(gateway.as_email(e))) & set(FEED), e["code"]


@pytest.mark.parametrize("spam", SPAM_EMAILS, ids=[s["code"] for s in SPAM_EMAILS])
def test_spam_content_is_well_formed_and_quarantined(spam):
    assert spam["code"] not in {e["code"] for e in EMAILS}
    assert spam["body"].count("{link}") == (1 if spam.get("link_url") else 0)
    for forbidden in ("<script", "<form", "<input", "<iframe", "javascript:", "<img"):
        assert forbidden not in spam["body"].lower()
    assert len(spam["indicators"]) >= 2
    verdict = gateway.evaluate(gateway.as_email(spam), FEED)
    assert verdict.verdict == config.GATEWAY_SPAM and verdict.reasons


@pytest.mark.parametrize("code, expected", [
    ("att-1-invoice-exe", config.GATEWAY_WARNING),      # executable attachment
    ("urg-1-mailbox-delete", config.GATEWAY_WARNING),   # http + shouting
    ("urg-1-invoice-legal", config.GATEWAY_WARNING),    # http + 'final notice'
    ("url-3-bank-statement", config.GATEWAY_CLEAN),     # typosquat: only a person sees it
    ("imp-3-finance-director", config.GATEWAY_CLEAN),
    ("att-3-review-iso", config.GATEWAY_CLEAN),         # .iso slips past filters
])
def test_heuristic_verdicts(code, expected):
    assert gateway.evaluate(email(code), FEED).verdict == expected


def test_genuine_mail_is_never_flagged():
    for e in EMAILS:
        if e["category"] == config.CATEGORY_LEGITIMATE:
            assert gateway.evaluate(gateway.as_email(e), FEED).verdict == config.GATEWAY_CLEAN


def test_filter_is_deliberately_imperfect():
    """Most phishing gets through without a banner: that is what training is for."""
    phishing = [e for e in EMAILS if e["category"] != config.CATEGORY_LEGITIMATE]
    clean = [e for e in phishing
             if gateway.evaluate(gateway.as_email(e), FEED).verdict == config.GATEWAY_CLEAN]
    assert len(clean) > len(phishing) / 2
    # Convincing (level 3) phishing always gets through; some crude (level 1) is flagged.
    assert all(e in clean for e in phishing if e["difficulty"] == 3)
    assert any(e not in clean for e in phishing if e["difficulty"] == 1)


def test_reported_domain_gives_a_danger_banner():
    blocked = {**FEED, "corvane-hr.com": config.BLOCK_SOURCE_REPORT}
    result = gateway.evaluate(email("imp-2-salary-letter"), blocked)
    assert result.verdict == config.GATEWAY_DANGER
    assert "reported" in result.reasons[0]


# -------------------------------------------------------------- database
def test_seed_loads_threat_feed_idempotently(db):
    seed_content(db)
    seed_content(db)
    rows = db.scalars(select(BlockedDomain)).all()
    assert {r.domain for r in rows} == set(FEED)
    assert all(r.source == config.BLOCK_SOURCE_FEED for r in rows)


def test_record_reports_skips_trusted_domains_and_counts_repeats(db):
    seed_content(db)
    ann, ben = make_trainee(db, "ann"), make_trainee(db, "ben")
    salary = db.scalar(select(Email).where(Email.code == "imp-2-salary-letter"))
    genuine = db.scalar(select(Email).where(Email.code == "leg-1-allhands"))
    assert gateway.record_reports(db, ann, [salary, genuine]) == ["corvane-hr.com"]
    assert gateway.record_reports(db, ben, [salary]) == []
    row = db.get(BlockedDomain, "corvane-hr.com")
    assert (row.source, row.report_count, row.first_reported_by) == \
        (config.BLOCK_SOURCE_REPORT, 2, ann.id)


def test_baseline_has_no_banners_but_a_spam_folder(db):
    seed_content(db)
    user = make_trainee(db, "ann")
    sim = simulation.start_session(db, user, rng=random.Random(3))
    assert {d.gateway_verdict for d in sim.deliveries} == {config.GATEWAY_CLEAN}
    spam = gateway.spam_for(db, sim)
    assert len(spam) == config.SPAM_FOLDER_SIZE
    # Resuming the open session shows the same Spam folder.
    assert simulation.start_session(db, user) is sim
    assert gateway.spam_for(db, sim) == spam

    view = facade.start_or_resume(db, user.id)
    assert len(view.spam) == config.SPAM_FOLDER_SIZE
    assert all(s.reasons and s.snippet for s in view.spam)
    assert all(e.snippet for e in view.emails)


def test_reports_protect_colleagues_in_adaptive_sessions(db, ml_env):
    seed_content(db)
    clock = Clock()
    bob = make_trainee(db, "bob")
    sim = simulation.start_session(db, bob)
    play_vigilant(db, sim, clock)
    done = pipeline.complete_session(db, sim, now=clock(1000))
    reported = {d for d in done.newly_blocked}
    assert "corvane-hr.com" in reported                       # from the baseline emails
    assert not any(is_trusted_host(d) for d in reported)
    assert db.scalar(select(func.count()).select_from(BlockedDomain).where(
        BlockedDomain.source == config.BLOCK_SOURCE_REPORT)) == len(reported)

    # Bob's next (adaptive) session is screened against the updated blocklist.
    sim2 = simulation.start_session(db, bob, rng=random.Random(5))
    blocked = gateway.blocked_domains(db)
    for d in sim2.deliveries:
        expected = gateway.evaluate(d.email, blocked).verdict
        if expected == config.GATEWAY_SPAM:
            expected = config.GATEWAY_DANGER
        assert d.gateway_verdict == expected
        assert (d.gateway_verdict == config.GATEWAY_CLEAN) == (not d.gateway_reasons)


def test_result_view_reports_filter_numbers(db, ml_env):
    seed_content(db)
    user = make_trainee(db, "cat")
    view = facade.start_or_resume(db, user.id)
    sim = simulation.get_open_session(db, user)
    play_vigilant(db, sim, Clock())
    result = facade.complete(db, user.id, view.id)
    assert result.spam_caught == config.SPAM_FOLDER_SIZE
    assert result.newly_blocked
    assert result.phishing_unflagged == result.phishing_total      # baseline: no banners
    assert all(r.body_html for r in result.rows)
