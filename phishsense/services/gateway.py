"""The mail gateway: a simulated spam/phishing filter in front of the inbox
(DESIGN.md section 14).

Why it exists
-------------
Real organisations filter mail before anyone sees it, and the filter stops
most crude phishing. It cannot stop everything: attackers register new
domains every day and write messages with nothing a machine can flag. The
gateway models that split, so the simulation shows *both* layers of defence:

* **Spam folder** - emails from domains on the threat feed are quarantined.
  The trainee can read them (with the reason they were caught) but not click.
* **Red banner (danger)** - the sender or link domain was reported by a
  trainee in this installation. Reports feed the blocklist, so one person's
  report protects everyone else (the human sensor network).
* **Yellow banner (warning)** - technical signals a filter can check on its
  own: executable or code-carrying attachments, unencrypted links, typical
  spam wording. Scored; a warning needs ``GATEWAY_WARN_SCORE`` points.
* **No banner (clean)** - everything else, which includes all well-made
  phishing: look-alike domains, plausible requests, polished text. Only the
  person reading can catch these, which is what the training is for.

The baseline session is shown without banners so it measures the trainee
alone and stays identical (and comparable) for everyone.

Domains are compared by their registrable part, approximated as the last two
labels (enough for the fictional ``name.tld`` domains used everywhere).
Trusted domains (content.TRUSTED_DOMAINS) are never blocked: a report of a
genuine email is a false alarm that a real security team would dismiss.
"""

from __future__ import annotations

import random
import re
from collections.abc import Iterable
from dataclasses import dataclass
from types import SimpleNamespace
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from phishsense import config
from phishsense.data import content
from phishsense.data.models import BlockedDomain, SimulationSession, SpamDelivery, User

# Attachments a gateway blocks or flags strongly: they run as soon as they are opened.
EXECUTABLE_EXTENSIONS = (".exe", ".scr", ".bat", ".js", ".vbs", ".lnk")
DOCUMENT_EXTENSIONS = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt")
SPAM_PHRASES = (
    "urgent", "immediately", "final notice", "will be deleted", "suspended",
    "act now", "verify your account", "congratulations", "!!!",
)
_CAPS_WORD = re.compile(r"\b[A-Z]{4,}\b")
_TAG = re.compile(r"<[^>]+>")


# ---------------------------------------------------------------------------
# Domains
# ---------------------------------------------------------------------------
def registrable_domain(host: str | None) -> str | None:
    """'portal.corvane.com.reset-account.info' -> 'reset-account.info'."""
    if not host:
        return None
    labels = host.lower().rstrip(".").split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else labels[0]


def sender_domain(address: str | None) -> str | None:
    if not address or "@" not in address:
        return None
    return registrable_domain(address.rsplit("@", 1)[1].strip(" >"))


def link_domain(url: str | None) -> str | None:
    if not url:
        return None
    return registrable_domain(urlsplit(url).hostname)


def untrusted_domains(email) -> list[str]:
    """Sender and link domains of ``email`` that are not trusted, in that order."""
    found = []
    for domain in (sender_domain(email.sender_address), link_domain(email.link_url)):
        if domain and not content.is_trusted_host(domain) and domain not in found:
            found.append(domain)
    return found


def threat_feed_domains() -> list[str]:
    """Domains of the quarantined spam catalogue: what the filter already knows."""
    domains = []
    for spam in content.SPAM_EMAILS:
        for d in untrusted_domains(as_email(spam)):
            if d not in domains:
                domains.append(d)
    return domains


def as_email(record: dict) -> SimpleNamespace:
    """A static content record with the attributes the gateway reads."""
    return SimpleNamespace(**{"link_text": None, "link_url": None, "attachment_name": None,
                              **record})


# ---------------------------------------------------------------------------
# Heuristic scoring (pure)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Signal:
    points: int
    reason: str


def _text(email) -> str:
    return f"{email.subject} {_TAG.sub(' ', email.body or '')}"


def attachment_signal(name: str | None) -> Signal | None:
    if not name:
        return None
    lower = name.lower()
    if lower.endswith(EXECUTABLE_EXTENSIONS):
        stem = lower.rsplit(".", 1)[0]
        disguise = " disguised as a document" if stem.endswith(DOCUMENT_EXTENSIONS) else ""
        return Signal(3, f"The attachment {name} is a program{disguise}.")
    if lower.endswith(content.DANGEROUS_EXTENSIONS):
        ext = lower.rsplit(".", 1)[1]
        return Signal(1, f"The attachment type .{ext} can carry hidden code.")
    return None


def score(email) -> list[Signal]:
    """Technical signals a filter can check without understanding the message."""
    signals = []
    attachment = attachment_signal(email.attachment_name)
    if attachment:
        signals.append(attachment)
    if email.link_url and urlsplit(email.link_url).scheme == "http":
        signals.append(Signal(1, "The link uses unencrypted http://."))
    text = _text(email)
    lower = text.lower()
    phrases = [p for p in SPAM_PHRASES if p in lower]
    shouting = len(_CAPS_WORD.findall(text)) >= 2
    if phrases or shouting:
        what = f"'{phrases[0]}'" if phrases else "words in capital letters"
        signals.append(Signal(1, f"Pressure wording typical of mass phishing ({what})."))
    return signals


@dataclass(frozen=True)
class Verdict:
    verdict: str
    reasons: tuple[str, ...]


def evaluate(email, blocked: dict[str, str]) -> Verdict:
    """Decide what the gateway does with ``email``.

    ``blocked`` maps blocked domains to their source (threat feed or report).
    """
    reasons = []
    feed_hit = report_hit = False
    for domain in untrusted_domains(email):
        source = blocked.get(domain)
        if source == config.BLOCK_SOURCE_FEED:
            feed_hit = True
            reasons.append(f"{domain} is on the threat feed of known phishing domains.")
        elif source == config.BLOCK_SOURCE_REPORT:
            report_hit = True
            reasons.append(f"{domain} was reported as phishing by someone in your organisation.")
    signals = score(email)
    if feed_hit:
        return Verdict(config.GATEWAY_SPAM, tuple(reasons + [s.reason for s in signals]))
    if report_hit:
        return Verdict(config.GATEWAY_DANGER, tuple(reasons + [s.reason for s in signals]))
    if sum(s.points for s in signals) >= config.GATEWAY_WARN_SCORE:
        return Verdict(config.GATEWAY_WARNING, tuple(s.reason for s in signals))
    return Verdict(config.GATEWAY_CLEAN, ())


# ---------------------------------------------------------------------------
# Blocklist
# ---------------------------------------------------------------------------
def blocked_domains(session: Session) -> dict[str, str]:
    return {b.domain: b.source for b in session.scalars(select(BlockedDomain))}


def sync_threat_feed(session: Session) -> int:
    """Make sure every threat-feed domain is blocked. Returns how many were added."""
    existing = blocked_domains(session)
    added = 0
    for domain in threat_feed_domains():
        if domain not in existing:
            session.add(BlockedDomain(domain=domain, source=config.BLOCK_SOURCE_FEED))
            added += 1
    session.flush()
    return added


def record_reports(session: Session, user: User, reported_phishing: Iterable) -> list[str]:
    """Add the untrusted domains of emails ``user`` reported to the blocklist.

    ``reported_phishing``: Email rows the user correctly reported. Returns the
    domains that were newly blocked by this call.
    """
    existing = {b.domain: b for b in session.scalars(select(BlockedDomain))}
    newly = []
    for email in reported_phishing:
        for domain in untrusted_domains(email):
            row = existing.get(domain)
            if row is None:
                row = BlockedDomain(domain=domain, source=config.BLOCK_SOURCE_REPORT,
                                    report_count=1, first_reported_by=user.id)
                session.add(row)
                existing[domain] = row
                newly.append(domain)
            elif row.source == config.BLOCK_SOURCE_REPORT and domain not in newly:
                row.report_count += 1
    session.flush()
    return newly


# ---------------------------------------------------------------------------
# Screening a session's mail
# ---------------------------------------------------------------------------
def screen_session(session: Session, sim: SimulationSession, rng: random.Random) -> None:
    """Set the gateway verdict of every delivered email and fill the Spam folder.

    Delivered emails are the ones that got past the filter, so a threat-feed
    hit (which should not happen with the shipped content) is shown as a red
    banner rather than moved out of the scored inbox.
    """
    blocked = blocked_domains(session)
    for delivery in sim.deliveries:
        if sim.kind == config.SESSION_KIND_BASELINE:
            delivery.gateway_verdict, delivery.gateway_reasons = config.GATEWAY_CLEAN, []
            continue
        result = evaluate(delivery.email, blocked)
        verdict = config.GATEWAY_DANGER if result.verdict == config.GATEWAY_SPAM else result.verdict
        delivery.gateway_verdict, delivery.gateway_reasons = verdict, list(result.reasons)

    codes = [s["code"] for s in content.SPAM_EMAILS]
    for position, code in enumerate(rng.sample(codes, min(config.SPAM_FOLDER_SIZE, len(codes)))):
        session.add(SpamDelivery(session_id=sim.id, position=position, code=code))
    session.flush()


def spam_for(session: Session, sim: SimulationSession) -> list[dict]:
    """The session's quarantined emails (content records), in folder order."""
    by_code = {s["code"]: s for s in content.SPAM_EMAILS}
    rows = session.scalars(
        select(SpamDelivery).where(SpamDelivery.session_id == sim.id).order_by(SpamDelivery.position)
    )
    return [by_code[r.code] for r in rows if r.code in by_code]


def spam_reasons(record: dict, blocked: dict[str, str]) -> tuple[str, ...]:
    return evaluate(as_email(record), blocked).reasons
