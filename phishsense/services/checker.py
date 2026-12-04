"""Real email checker (DESIGN.md section 17).

A trainee pastes an email they actually received (sender, subject, text,
attachment names) and gets the same red-flag analysis the simulation
teaches, applied to the real world. It turns the training into a habit they
can use at work, and it is honest about its limits: finding no warning sign
never proves an email is safe.

Everything runs on this computer: nothing is stored, looked up or sent, and
no link is ever opened. Pure functions, no database.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from phishsense import config
from phishsense.data import content
from phishsense.services import redflags

LIKELY_PHISHING = "Likely phishing"
SUSPICIOUS = "Suspicious"
NO_SIGNS = "No common warning signs found"
LIKELY_SCORE = 5
SUSPICIOUS_SCORE = 2

FREE_WEBMAIL = ("gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
                "yahoo.com", "aol.com", "icloud.com", "proton.me", "protonmail.com", "gmx.com",
                "mail.com", "yandex.com", "zoho.com", "rediffmail.com", "quickmail.net")
ORGANISATION_WORDS = ("bank", "support", "security", "service", "team", "it ", "helpdesk",
                      "help desk", "admin", "payroll", "hr", "human resources", "ceo",
                      "director", "account", "billing", "finance", "department", "official",
                      "delivery", "courier", "tax", "customs", "office")
SHORTENERS = ("bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
              "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc")
RISKY_TLDS = (".zip", ".mov", ".top", ".xyz", ".click", ".win", ".tk", ".gq", ".ml", ".cf",
              ".work", ".loan", ".country", ".rest", ".cam", ".biz", ".cc")
SECURITY_WORDS = ("secure", "verify", "login", "signin", "account", "update", "confirm",
                  "support", "alert", "unlock", "password", "wallet", "refund")
# Two-label public suffixes, so 'mail.example.co.uk' -> 'example.co.uk'.
SECOND_LEVEL = ("co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.in", "org.in",
                "ac.in", "gov.in", "co.jp", "com.br", "co.nz", "co.za", "com.sg", "com.my")
_URL = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.IGNORECASE)
_ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")

TOPIC_FOR_KIND = {
    redflags.KIND_SENDER: config.VECTOR_IMPERSONATION,
    redflags.KIND_LINK: config.VECTOR_URL_SPOOFING,
    redflags.KIND_ATTACHMENT: config.VECTOR_ATTACHMENT,
    redflags.KIND_PRESSURE: config.VECTOR_URGENCY,
    redflags.KIND_REQUEST: config.VECTOR_IMPERSONATION,
    redflags.KIND_GREETING: config.VECTOR_IMPERSONATION,
}

ADVICE = (
    "Do not click its links or open its attachments while you are unsure.",
    "Reach the company yourself: type the website address or use a phone number you "
    "already know - never the ones in the email.",
    "Never send passwords, codes or bank details by email, whoever asks.",
    "Report it to your IT or security team (use your mail program's Report phishing "
    "button). That helps the filter protect everyone.",
)
NO_SIGNS_CAVEAT = ("No common warning signs does not mean safe. Well-made phishing can look "
                   "perfect. If the email asks you to act, check it through a channel you know.")


@dataclass(frozen=True)
class Finding:
    kind: str
    title: str
    detail: str
    points: int

    @property
    def topic_label(self) -> str:
        return config.TOPIC_LABELS[TOPIC_FOR_KIND[self.kind]]

    @property
    def habit(self) -> str:
        return redflags.HABITS[self.kind]


@dataclass(frozen=True)
class CheckReport:
    verdict: str
    score: int
    findings: tuple[Finding, ...]
    sender_address: str | None
    links: tuple[str, ...]

    @property
    def advice(self) -> tuple[str, ...]:
        return ADVICE if self.findings else (NO_SIGNS_CAVEAT,) + ADVICE[1:2]


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
def registrable(host: str | None) -> str | None:
    if not host:
        return None
    labels = host.lower().strip(" .<>").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else labels[0]


def parse_sender(raw: str) -> tuple[str, str | None]:
    """'Name <addr>' or 'addr' -> (display name, address or None)."""
    raw = (raw or "").strip()
    addresses = _ADDRESS.findall(raw)
    if not addresses:
        return raw, None
    address = addresses[-1]
    name = raw.replace(f"<{address}>", "").replace(address, "").strip(' "<>')
    return name, address.lower()


def extract_links(text: str) -> list[str]:
    links: list[str] = []
    for m in _URL.finditer(text or ""):
        url = m.group(0).rstrip(".,;:!?")
        if url.lower().startswith("www."):
            url = "http://" + url
        if url not in links:
            links.append(url)
    return links


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------
def _sender_findings(name: str, address: str | None) -> list[Finding]:
    found: list[Finding] = []
    if address is None:
        return found
    domain = registrable(address.rsplit("@", 1)[1])
    lower_name = f"{name.lower()} "
    if domain in FREE_WEBMAIL and any(w in lower_name for w in ORGANISATION_WORDS):
        found.append(Finding(redflags.KIND_SENDER, "Organisation name, personal mail address",
                             f"The name says '{name}', but it was sent from a free {domain} "
                             "account. Companies and managers write from their own domain.", 2))
    other = [a for a in _ADDRESS.findall(name) if a.lower() != address]
    if other:
        found.append(Finding(redflags.KIND_SENDER, "Display name hides another address",
                             f"The display name shows {other[0]}, but the real sender is "
                             f"{address}. The display name can be anything.", 2))
    stem = domain.split(".")[0]
    if "xn--" in domain:
        found.append(Finding(redflags.KIND_SENDER, "Disguised characters in the domain",
                             f"{domain} uses look-alike letters from other alphabets.", 3))
    elif re.search(r"[a-z][01]|[01][a-z]", stem):
        found.append(Finding(redflags.KIND_SENDER, "Digits replacing letters",
                             f"{domain} mixes the digits 0/1 into a name, a trick to look "
                             "like o/l.", 2))
    if not content.is_trusted_host(domain) and any(
            redflags.brand(t) in domain for t in content.TRUSTED_DOMAINS):
        found.append(Finding(redflags.KIND_SENDER, "Look-alike domain",
                             redflags.describe_domain(domain), 2))
    words = [w for w in SECURITY_WORDS if w in stem]
    if words and domain not in FREE_WEBMAIL:
        found.append(Finding(redflags.KIND_SENDER, "Domain built from security words",
                             f"{domain} contains '{words[0]}'. Real companies rarely "
                             "need such words in their domain; scammers use them to "
                             "sound official.", 1))
    return found


def _link_findings(links: list[str], sender_domain: str | None) -> list[Finding]:
    found: list[Finding] = []
    seen_titles: set[str] = set()

    def add(title, detail, points):
        if title not in seen_titles:
            seen_titles.add(title)
            found.append(Finding(redflags.KIND_LINK, title, detail, points))

    for url in links:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if not host:
            continue
        domain = registrable(host)
        if _is_ip(host):
            add("Link to a bare IP address", f"{url} points to a number, not a named "
                "website. Genuine companies use their domain.", 3)
            continue
        if "xn--" in host:
            add("Disguised characters in a link", f"{host} uses look-alike letters from "
                "other alphabets.", 3)
        if "@" in parts.netloc:
            add("'@' trick in a link", f"Everything before the @ in {url} is ignored; the "
                f"browser really goes to {host}.", 2)
        if domain in SHORTENERS:
            add("Shortened link", f"{url} hides where it goes. Do not open it; ask the "
                "sender for the real address.", 1)
        if parts.scheme == "http":
            add("Unencrypted link", f"{url} uses http://, not https://.", 1)
        if host.endswith(RISKY_TLDS):
            add("Unusual domain ending", f"{domain} uses an ending that is cheap and "
                "popular with phishing sites.", 1)
        labels = host.split(".")
        if len(labels) >= 4 or re.search(r"\.(com|org|net|gov)\.", host.removesuffix(domain)):
            add("Read the address from the right", f"{host} really belongs to {domain}; the "
                "familiar-looking words before it mean nothing.", 2)
        if any(w in domain.split(".")[0] for w in SECURITY_WORDS):
            add("Link domain built from security words", f"{domain} uses words like "
                "'secure' or 'login' to look official.", 1)
        if not content.is_trusted_host(domain) and any(
                redflags.brand(t) in domain for t in content.TRUSTED_DOMAINS):
            add("Look-alike link domain", redflags.describe_domain(domain), 2)
        if sender_domain and domain != sender_domain and domain not in SHORTENERS:
            add("Links go to a different domain than the sender",
                f"The email comes from {sender_domain} but links to {domain}. Not always "
                "bad, but worth checking.", 1)
    return found


def _wording_findings(subject: str, body: str) -> list[Finding]:
    text = f"{subject}\n{body}"
    found = []
    greeting = redflags.find_phrases(redflags.GREETING_PATTERNS, text)
    if greeting:
        found.append(Finding(redflags.KIND_GREETING, "Generic greeting",
                             f"'{greeting[0]}' - the sender does not seem to know you.", 1))
    pressure = redflags.find_phrases(redflags.PRESSURE_PATTERNS, text)
    if pressure:
        found.append(Finding(redflags.KIND_PRESSURE, "Pressure and deadlines",
                             "Words like " + ", ".join(f"'{p}'" for p in pressure[:3])
                             + " push you to act before you check.", 1))
    request = redflags.find_phrases(redflags.REQUEST_PATTERNS, text)
    if request:
        found.append(Finding(redflags.KIND_REQUEST, "Asks for something sensitive",
                             "It mentions " + ", ".join(f"'{r}'" for r in request[:3])
                             + ". Passwords, payments and security switches should never "
                             "be handled through an email.", 2))
    return found


def _attachment_findings(names: list[str]) -> list[Finding]:
    found = []
    for name in names:
        explanation = redflags.attachment_explanation(name)
        if explanation:
            points = 3 if name.lower().endswith(redflags.EXECUTABLE) else 2
            found.append(Finding(redflags.KIND_ATTACHMENT, "Dangerous attachment",
                                 explanation, points))
    return found


def check(*, sender: str = "", subject: str = "", body: str = "",
          attachments: str = "") -> CheckReport:
    """Analyse a pasted email. ``attachments``: file names separated by commas,
    semicolons or new lines (attachment names written in the body count too)."""
    name, address = parse_sender(sender)
    sender_domain = registrable(address.rsplit("@", 1)[1]) if address else None
    links = extract_links(f"{body}\n{subject}")
    names = [n.strip() for n in re.split(r"[,;\n]", attachments or "") if n.strip()]
    names += [n for n in re.findall(r"[\w-]+(?:\.[A-Za-z0-9]{2,4}){1,2}", body or "")
              if redflags.attachment_explanation(n) and n not in names
              and not any(n in link for link in links)]

    findings = (_sender_findings(name, address) + _link_findings(links, sender_domain)
                + _attachment_findings(names) + _wording_findings(subject, body))
    score = sum(f.points for f in findings)
    verdict = LIKELY_PHISHING if score >= LIKELY_SCORE else \
        SUSPICIOUS if score >= SUSPICIOUS_SCORE else NO_SIGNS
    return CheckReport(verdict, score, tuple(findings), address, tuple(links))


# A fictional example for demonstrations (the "Load example" button).
EXAMPLES = {
    "Suspicious: parcel fee": dict(
        sender='"SwiftParcel Delivery Team" <swiftparcel.delivery@gmail.com>',
        subject="URGENT: your parcel will be returned today",
        body=("Dear Customer,\n\nWe tried to deliver your parcel but a customs fee of EUR 1.99 "
              "is unpaid. Pay immediately or the parcel will be returned to sender within "
              "24 hours:\n\nhttp://swiftparcel.com.parcel-fee-payment.top/pay\n\n"
              "Please confirm your card details to release the parcel."),
        attachments="",
    ),
    "Genuine: team update": dict(
        sender="Sofia Marin <sofia.marin@corvane.com>",
        subject="Sprint 42 retrospective notes",
        body=("Hi all,\n\nThe notes from Thursday's retrospective are on the team page: "
              "https://intranet.corvane.com/teams/platform/retro-42\n\nThanks,\nSofia"),
        attachments="",
    ),
}
