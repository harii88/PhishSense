"""Is the training working? (DESIGN.md section 16)

The rest of the app *predicts* risk; this module *measures* change, using
only what trainees actually did in their simulations:

* **Per session, on its own** - mistakes and reports in each session, not the
  3-session rolling window the models use, so change is not smoothed away.
* **Before / after each training** - for every completed training assignment,
  the trainee's rate on what that training teaches, in the sessions before it
  was assigned vs the sessions after its quiz was passed:

  ===================  ==========================================  ==========
  training topic       measured by                                 better if
  ===================  ==========================================  ==========
  an attack type       mistakes on that type of phishing email     lower
  Pause and inspect    phishing links/attachments opened           lower
  Reporting            phishing emails reported                    higher
  ===================  ==========================================  ==========

* **First vs latest session** - the trainee's starting point vs now.

A *mistake* is a phishing email that was clicked/opened or marked as safe
(the error definition used everywhere). Later sessions are usually harder
(adaptive difficulty), so the mean difficulty of each session is reported
next to its numbers: an unchanged mistake rate at a higher level is still
improvement. These are observations from this installation, not a
controlled experiment: there is no untrained control group.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from phishsense import config
from phishsense.data.models import (
    Email,
    EmailOutcome,
    SimulationSession,
    TrainingAssignment,
    User,
)

ERROR_DECISIONS = (config.DECISION_CLICKED, config.DECISION_MARKED_SAFE)


def _rate(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


# ---------------------------------------------------------------------------
# One trainee
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Outcome:
    category: str
    decision: str
    difficulty: int


@dataclass(frozen=True)
class SessionResult:
    number: int
    completed_at: datetime
    kind: str
    outcomes: tuple[Outcome, ...]

    @property
    def phishing(self) -> list[Outcome]:
        return [o for o in self.outcomes if o.category != config.CATEGORY_LEGITIMATE]

    @property
    def mistakes(self) -> int:
        return sum(1 for o in self.phishing if o.decision in ERROR_DECISIONS)

    @property
    def mistake_rate(self) -> float | None:
        return _rate(self.mistakes, len(self.phishing))

    @property
    def report_rate(self) -> float | None:
        return _rate(sum(1 for o in self.phishing if o.decision == config.DECISION_REPORTED),
                     len(self.phishing))

    @property
    def mean_difficulty(self) -> float | None:
        levels = [o.difficulty for o in self.phishing]
        return sum(levels) / len(levels) if levels else None


@dataclass(frozen=True)
class Measure:
    """How a training topic is measured."""
    label: str
    higher_is_better: bool


def measure_for(topic: str) -> Measure:
    if topic == config.TOPIC_REPORTING:
        return Measure("phishing emails reported", True)
    if topic == config.TOPIC_PAUSE_INSPECT:
        return Measure("phishing links/attachments opened", False)
    return Measure(f"mistakes on {config.VECTOR_LABELS[topic]} emails", False)


def _count(topic: str, outcomes: list[Outcome]) -> tuple[int, int]:
    """(hits, total) of the topic's measure over ``outcomes``."""
    phishing = [o for o in outcomes if o.category != config.CATEGORY_LEGITIMATE]
    if topic == config.TOPIC_REPORTING:
        return sum(o.decision == config.DECISION_REPORTED for o in phishing), len(phishing)
    if topic == config.TOPIC_PAUSE_INSPECT:
        return sum(o.decision == config.DECISION_CLICKED for o in phishing), len(phishing)
    of_type = [o for o in phishing if o.category == topic]
    return sum(o.decision in ERROR_DECISIONS for o in of_type), len(of_type)


@dataclass(frozen=True)
class TopicEffect:
    title: str
    topic: str
    topic_label: str
    level: int
    passed_at: datetime
    measure: Measure
    before_hits: int
    before_total: int
    after_hits: int
    after_total: int

    @property
    def before(self) -> float | None:
        return _rate(self.before_hits, self.before_total)

    @property
    def after(self) -> float | None:
        return _rate(self.after_hits, self.after_total)

    @property
    def measured(self) -> bool:
        return self.before is not None and self.after is not None

    @property
    def improvement(self) -> float | None:
        """Positive = better, in percentage points of the measure."""
        if not self.measured:
            return None
        delta = self.after - self.before
        return delta if self.measure.higher_is_better else -delta


@dataclass(frozen=True)
class Effectiveness:
    sessions: list[SessionResult]
    topics: list[TopicEffect]

    @property
    def first(self) -> SessionResult | None:
        return self.sessions[0] if self.sessions else None

    @property
    def latest(self) -> SessionResult | None:
        return self.sessions[-1] if len(self.sessions) >= 2 else None

    @property
    def mistake_change(self) -> float | None:
        """Latest minus first mistake rate (negative = fewer mistakes)."""
        if self.latest is None or self.first.mistake_rate is None \
                or self.latest.mistake_rate is None:
            return None
        return self.latest.mistake_rate - self.first.mistake_rate

    def summary(self) -> str:
        if not self.sessions:
            return "Complete a simulation to start measuring."
        if self.latest is None:
            return ("Your first session is your starting point. After the next one you will "
                    "see whether your mistakes go down.")
        first, latest = self.first, self.latest
        text = (f"First session: {first.mistakes} of {len(first.phishing)} phishing emails "
                f"were mistakes ({first.mistake_rate:.0%}). Latest session: {latest.mistakes} "
                f"of {len(latest.phishing)} ({latest.mistake_rate:.0%})")
        if first.mean_difficulty and latest.mean_difficulty \
                and latest.mean_difficulty > first.mean_difficulty + 0.2:
            text += (f", on harder emails (level {latest.mean_difficulty:.1f} vs "
                     f"{first.mean_difficulty:.1f})")
        text += "."
        measured = [t for t in self.topics if t.measured]
        if measured:
            better = sum(1 for t in measured if t.improvement > 0)
            text += f" {better} of {len(measured)} measured trainings were followed by improvement."
        return text


def _sessions(session: Session, user: User) -> list[SessionResult]:
    rows = session.execute(
        select(SimulationSession, Email.category, Email.difficulty, EmailOutcome.decision)
        .join(EmailOutcome, EmailOutcome.session_id == SimulationSession.id)
        .join(Email, Email.id == EmailOutcome.email_id)
        .where(SimulationSession.user_id == user.id, SimulationSession.completed_at.is_not(None))
        .order_by(SimulationSession.completed_at, SimulationSession.id)
    ).all()
    grouped: dict[int, tuple[SimulationSession, list[Outcome]]] = {}
    for sim, category, difficulty, decision in rows:
        grouped.setdefault(sim.id, (sim, []))[1].append(Outcome(category, decision, difficulty))
    return [SessionResult(n, sim.completed_at, sim.kind, tuple(outs))
            for n, (sim, outs) in enumerate(grouped.values(), start=1)]


def for_user(session: Session, user: User) -> Effectiveness:
    sessions = _sessions(session, user)
    assignments = session.scalars(
        select(TrainingAssignment)
        .where(TrainingAssignment.user_id == user.id, TrainingAssignment.completed_at.is_not(None))
        .order_by(TrainingAssignment.completed_at, TrainingAssignment.id)
    )
    topics = []
    for a in assignments:
        topic = a.module.topic
        before = [o for s in sessions if s.completed_at <= a.assigned_at for o in s.outcomes]
        after = [o for s in sessions if s.completed_at > a.completed_at for o in s.outcomes]
        bh, bt = _count(topic, before)
        ah, at = _count(topic, after)
        topics.append(TopicEffect(a.module.title, topic, config.TOPIC_LABELS[topic],
                                  a.module.level, a.completed_at, measure_for(topic),
                                  bh, bt, ah, at))
    return Effectiveness(sessions, topics)


# ---------------------------------------------------------------------------
# Whole programme (admin)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class TopicSummary:
    topic_label: str
    measure: Measure
    trainings: int         # completed trainings with data before and after them
    mean_before: float
    mean_after: float
    improved: int          # of those, how many were followed by a better measure

    @property
    def improvement(self) -> float:
        delta = self.mean_after - self.mean_before
        return delta if self.measure.higher_is_better else -delta


@dataclass(frozen=True)
class ProgrammeEffect:
    trainees_compared: int                 # with at least two sessions
    mean_first_mistakes: float | None
    mean_latest_mistakes: float | None
    mean_first_reports: float | None
    mean_latest_reports: float | None
    improved: int                          # fewer mistakes in latest than first
    unchanged: int
    worse: int
    topics: list[TopicSummary]


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def for_programme(session: Session, users: list[User]) -> ProgrammeEffect:
    firsts, latests, first_reports, latest_reports = [], [], [], []
    improved = unchanged = worse = 0
    by_topic: dict[str, list[TopicEffect]] = defaultdict(list)
    for user in users:
        eff = for_user(session, user)
        if eff.latest is not None and eff.first.mistake_rate is not None \
                and eff.latest.mistake_rate is not None:
            firsts.append(eff.first.mistake_rate)
            latests.append(eff.latest.mistake_rate)
            first_reports.append(eff.first.report_rate)
            latest_reports.append(eff.latest.report_rate)
            change = eff.latest.mistake_rate - eff.first.mistake_rate
            if change < -1e-9:
                improved += 1
            elif change > 1e-9:
                worse += 1
            else:
                unchanged += 1
        for t in eff.topics:
            if t.measured:
                by_topic[t.topic].append(t)

    topics = []
    for topic in config.TOPICS:
        effects = by_topic.get(topic)
        if not effects:
            continue
        topics.append(TopicSummary(
            config.TOPIC_LABELS[topic], measure_for(topic), len(effects),
            _mean([e.before for e in effects]), _mean([e.after for e in effects]),
            sum(1 for e in effects if e.improvement > 0),
        ))
    return ProgrammeEffect(len(firsts), _mean(firsts), _mean(latests), _mean(first_reports),
                           _mean(latest_reports), improved, unchanged, worse, topics)
