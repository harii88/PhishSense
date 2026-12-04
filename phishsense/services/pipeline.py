"""The closed loop in one call: what happens when a trainee finishes a session.

    finish_session      events -> outcomes -> feature snapshot   (simulation)
    update_levels       per-vector difficulty for the next inbox  (adaptive)
    predict_for         K-Means profile + Random Forest risk      (ml.registry)
    assign_training     recommendations -> assignments            (adaptive)
    record_reports      reported domains -> gateway blocklist     (gateway)

The UI calls :func:`complete_session` inside one ``session_scope``, so either
every step is saved or none is.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy.orm import Session

from phishsense import config
from phishsense.data.models import MLPrediction, SimulationSession, TrainingAssignment, User
from phishsense.services import adaptive, gateway, simulation
from phishsense.services.ml import registry


@dataclass(frozen=True)
class CompletedSession:
    summary: simulation.SessionSummary
    level_changes: list[adaptive.LevelChange]
    prediction: MLPrediction
    assignments: list[TrainingAssignment]
    # Domains this session's reports added to the gateway blocklist.
    newly_blocked: tuple[str, ...] = ()


def complete_session(
    session: Session, sim: SimulationSession, *, now: datetime | None = None
) -> CompletedSession:
    user = session.get(User, sim.user_id)
    summary = simulation.finish_session(session, sim, now=now)
    level_changes = adaptive.update_levels(session, user, summary)
    prediction = registry.predict_for(session, user, summary.features)
    assignments = adaptive.assign_training(
        session, user, prediction, summary.history, adaptive.current_levels(session, user)
    )
    # Reported phishing protects everyone else: the gateway blocks those domains.
    reported = [i.email for i in summary.items
                if i.email.is_phishing and i.outcome.decision == config.DECISION_REPORTED]
    newly_blocked = gateway.record_reports(session, user, reported)
    return CompletedSession(summary, level_changes, prediction, assignments, tuple(newly_blocked))
