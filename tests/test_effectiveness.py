"""Training effectiveness: measured change per session and before/after each training."""

from __future__ import annotations

import random
import pytest

from phishsense import config
from phishsense.data.models import utcnow
from phishsense.data.seed import seed_content
from phishsense.services import admin, effectiveness, facade, pipeline, quiz, sample_data, simulation
from tests.helpers import Clock, make_trainee, play_impulsive, play_vigilant


def pass_quiz(db, user, assignment, when):
    attempt = quiz.start_quiz(db, user, assignment, rng=random.Random(0))
    for q in attempt.questions:
        quiz.answer(db, user, attempt, q, q.correct_index)
    assert quiz.finish_quiz(db, user, attempt).passed
    assignment.completed_at = when          # on the test's clock, like real use


def test_measure_definitions():
    assert effectiveness.measure_for(config.TOPIC_REPORTING).higher_is_better
    assert not effectiveness.measure_for(config.TOPIC_PAUSE_INSPECT).higher_is_better
    assert "URL spoofing" in effectiveness.measure_for(config.VECTOR_URL_SPOOFING).label


def test_impulsive_then_trained_user_improves(db, ml_env):
    seed_content(db)
    clock = Clock()
    alice = make_trainee(db, "alice")

    sim = simulation.start_session(db, alice)
    play_impulsive(db, sim, clock)
    done = pipeline.complete_session(db, sim, now=clock(1000))
    for a in done.assignments:
        a.assigned_at = clock(0)
    eff = effectiveness.for_user(db, alice)
    assert eff.first.mistake_rate == 1.0 and eff.latest is None
    assert "starting point" in eff.summary()
    assert eff.topics == []                       # nothing passed yet

    required = next(a for a in done.assignments if a.mandatory)
    assert required.module.topic == config.VECTOR_URL_SPOOFING
    pass_quiz(db, alice, required, clock(60_000))

    sim2 = simulation.start_session(db, alice, rng=random.Random(1))
    play_vigilant(db, sim2, clock)
    pipeline.complete_session(db, sim2, now=clock(1000))

    eff = effectiveness.for_user(db, alice)
    assert [s.number for s in eff.sessions] == [1, 2]
    assert eff.latest.mistake_rate == 0.0 and eff.mistake_change == -1.0
    url = next(t for t in eff.topics if t.topic == config.VECTOR_URL_SPOOFING)
    assert (url.before_hits, url.before_total) == (2, 2)
    assert url.after_total == config.SESSION_WEAK_VECTOR_SLOTS and url.after_hits == 0
    assert url.improvement == pytest.approx(1.0)
    assert "1 of 1 measured trainings" in eff.summary()

    # The trainee's Progress data carries it.
    assert facade.progress(db, alice.id).effectiveness.latest.number == 2

    # Programme view.
    prog = effectiveness.for_programme(db, [alice])
    assert (prog.trainees_compared, prog.improved, prog.worse) == (1, 1, 0)
    topic = next(t for t in prog.topics if t.topic_label == "URL spoofing")
    assert (topic.trainings, topic.improved) == (1, 1)
    assert topic.improvement == pytest.approx(1.0)


def test_training_without_later_session_is_not_measured_yet(db, ml_env):
    seed_content(db)
    clock = Clock()
    bob = make_trainee(db, "bob")
    sim = simulation.start_session(db, bob)
    play_impulsive(db, sim, clock)
    done = pipeline.complete_session(db, sim, now=clock(1000))
    required = next(a for a in done.assignments if a.mandatory)
    required.assigned_at = clock(0)
    pass_quiz(db, bob, required, clock(1000))
    topic = effectiveness.for_user(db, bob).topics[0]
    assert not topic.measured and topic.improvement is None


def test_sample_users_produce_measurable_trainings(db, ml_env):
    """Sample data is back-dated; trainings must be dated on the same timeline."""
    seed_content(db)
    sample_data.generate(db, 12, seed=3)
    from phishsense.data.seed import ensure_admin
    boss = ensure_admin(db, username="boss", password="admin-pass1")
    prog = admin.training_effect(db, boss.id)
    assert prog.trainees_compared >= 8
    assert prog.topics and all(t.trainings >= 1 for t in prog.topics)
    for user in admin._trainees(db):
        for a in user.assignments:
            if a.completed_at is not None:
                assert a.assigned_at <= a.completed_at <= utcnow()
