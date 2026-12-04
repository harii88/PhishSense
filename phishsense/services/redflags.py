"""Red-flag analysis and the annotated replay of an email (DESIGN.md section 15).

Used in two places:

* **Teachable moment** - right after a trainee clicks a phishing link or
  opens a phishing attachment, the same email is shown again with every red
  flag highlighted in place and numbered, each with what it means and the
  habit that would have caught it. Feedback at the moment of the mistake,
  on the message that caused it ("embedded training"), is the training method;
  the lessons and quizzes reinforce it afterwards.
* **Real email checker** (services/checker.py) - the same analysis on an
  email the trainee pastes in.

Everything here is pure (no database) and offline.
"""

from __future__ import annotations

import difflib
import html
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

from phishsense.data import content
from phishsense.services.gateway import link_domain, registrable_domain, sender_domain

KIND_SENDER = "sender"
KIND_LINK = "link"
KIND_ATTACHMENT = "attachment"
KIND_PRESSURE = "pressure"
KIND_REQUEST = "request"
KIND_GREETING = "greeting"

# The habit that catches each kind of red flag (shown as "next time").
HABITS = {
    KIND_SENDER: "Open the sender details and read the real address, not the display name.",
    KIND_LINK: "Hover over every link first and read the domain from the right-hand end.",
    KIND_ATTACHMENT: "Never open programs, macro files, archives or disk images from email.",
    KIND_PRESSURE: "When a message rushes you, slow down: deadlines are a pressure tactic.",
    KIND_REQUEST: "Check unusual requests through a channel you already know (phone, portal).",
    KIND_GREETING: "Real senders who know you use your name; a generic greeting is a warning.",
}

PRESSURE_PATTERNS = (
    r"\burgent(?:ly)?\b", r"\bimmediately\b", r"\bfinal notice\b", r"\btoday\b", r"\btonight\b",
    r"\bwithin \d+ hours\b", r"\bin \d+ hours\b", r"\b\d+ hours\b", r"\bexpires?\b",
    r"\bwill be deleted\b", r"\bsuspend(?:ed|ion)\b", r"\blegal action\b", r"\bact now\b",
    r"\bbefore (?:the )?\d+ ?[ap]m\b", r"\bby \d+ ?[ap]m\b", r"\bdeadline\b",
    r"\breturned to sender\b", r"\bclamped\b", r"\bdelay in this month's salary\b",
    r"\bonly \d+ places left\b", r"\bpermanently\b",
)
REQUEST_PATTERNS = (
    r"\bpassword\b", r"\bbank details\b", r"\bbank account\b", r"\bcard details\b",
    r"\bgift cards?\b", r"\bsend me the codes\b", r"\bkeep this confidential\b",
    r"\benable (?:editing|content)\b", r"\bsign in with your company email\b",
    r"\bcopy of your id\b", r"\bconfirm their bank details\b", r"\bwire transfer\b",
    r"\bverify your (?:account|information|informations|identity)\b",
)
GREETING_PATTERNS = (
    r"\bdear (?:valued )?customer\b", r"\bdear employee\b", r"\battention user\b",
    r"\bdear (?:user|sir|madam|winner|taxpayer|client)\b", r"\bhello friend\b",
)

EXECUTABLE = (".exe", ".scr", ".bat", ".js", ".vbs", ".lnk")
MACRO = (".xlsm", ".docm", ".pptm")
ARCHIVE = (".zip", ".rar", ".7z")
WEBPAGE = (".html", ".htm")
DISK_IMAGE = (".iso", ".img")

HIGHLIGHT = "background:#fee2e2; color:#991b1b; font-weight:600; border-bottom:2px solid #dc2626;"
MARK = "color:#dc2626; font-weight:700;"
_TAG_SPLIT = re.compile(r"(<[^>]+>)")
_ANCHOR = re.compile(r'<a href="[^"]*">(.*?)</a>', re.S)


@dataclass(frozen=True)
class RedFlag:
    number: int
    kind: str
    title: str
    detail: str
    excerpts: tuple[str, ...] = ()   # text highlighted in the replay

    @property
    def habit(self) -> str:
        return HABITS[self.kind]


# ---------------------------------------------------------------------------
# Domain explanations
# ---------------------------------------------------------------------------
def brand(domain: str) -> str:
    return domain.split(".")[0]


def describe_domain(domain: str, trusted: tuple[str, ...] = content.TRUSTED_DOMAINS) -> str:
    """Why ``domain`` is not the genuine one it may imitate."""
    normalised = domain.replace("0", "o").replace("1", "l")
    for t in trusted:
        if normalised == t and domain != t:
            return f"{domain} swaps a letter for a digit to look like {t}."
    for t in trusted:
        if brand(domain) == brand(t) and domain != t:
            return f"{domain} has the right name but the wrong ending - the genuine domain is {t}."
    for t in trusted:
        if brand(t) in domain and domain != t:
            return (f"{domain} contains '{brand(t)}' but is not {t}. Anyone can register a "
                    "name like this.")
    for t in trusted:
        if difflib.SequenceMatcher(None, domain, t).ratio() >= 0.8:
            return f"{domain} differs from {t} by a letter or two (typosquatting)."
    return f"{domain} is an outside domain, not one of the organisations you deal with."


# ---------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------
def _plain(body_html: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", " ", body_html or ""))


def find_phrases(patterns, text: str) -> list[str]:
    """Distinct matches; a match inside a longer one ('24 hours' in 'within
    24 hours') is dropped so it is not highlighted twice."""
    found: list[str] = []
    for pattern in patterns:
        for m in re.finditer(pattern, text, re.IGNORECASE):
            new = m.group(0)
            if any(new.lower() in f.lower() for f in found):
                continue
            found = [f for f in found if f.lower() not in new.lower()] + [new]
    return found


def attachment_explanation(name: str) -> str | None:
    lower = name.lower()
    if lower.endswith(EXECUTABLE):
        stem = lower.rsplit(".", 1)[0]
        if "." in stem:
            return (f"{name} ends in .{lower.rsplit('.', 1)[1]}: it is a program wearing a "
                    "document's name (double extension).")
        return f"{name} is a program; opening it runs it."
    if lower.endswith(MACRO):
        return f"{name} is a macro-enabled Office file that can run code once you 'enable content'."
    if lower.endswith(ARCHIVE):
        return f"{name} is a compressed archive, a common way to hide malware from scanners."
    if lower.endswith(WEBPAGE):
        return f"{name} opens a local web page that can show a fake sign-in form."
    if lower.endswith(DISK_IMAGE):
        return f"{name} is a disk image, used to smuggle malware past email filters."
    return None


def analyse(*, sender_name: str, sender_address: str, subject: str, body_html: str,
            link_text: str | None = None, link_url: str | None = None,
            attachment_name: str | None = None,
            trusted: tuple[str, ...] = content.TRUSTED_DOMAINS) -> list[RedFlag]:
    """Red flags in an email, numbered in reading order (header, link,
    attachment, then wording)."""
    flags: list[RedFlag] = []

    def add(kind, title, detail, excerpts=()):
        flags.append(RedFlag(len(flags) + 1, kind, title, detail, tuple(excerpts)))

    s_domain = sender_domain(sender_address)
    if s_domain and not _trusted(s_domain, trusted):
        detail = describe_domain(s_domain, trusted)
        if any(brand(t) in sender_name.lower().replace(" ", "") for t in trusted):
            detail += f" The display name '{sender_name}' can be typed by anyone."
        add(KIND_SENDER, "Sender address", detail, [sender_address])

    if link_url:
        host = urlsplit(link_url).hostname or ""
        l_domain = link_domain(link_url)
        if l_domain and not _trusted(l_domain, trusted):
            parts = []
            shown = urlsplit(link_text).hostname if (link_text or "").startswith("http") else None
            if shown and shown != host:
                parts.append(f"The link text shows {shown}, but the link really goes to {host}.")
            if host != l_domain and any(brand(t) in host.removesuffix(l_domain) for t in trusted):
                parts.append(f"Read the address from the right: it ends in {l_domain}, so "
                             f"that is who owns it, whatever comes before.")
            description = describe_domain(l_domain, trusted)
            generic = description.endswith("organisations you deal with.")
            if l_domain == s_domain and flags and flags[0].kind == KIND_SENDER:
                if not parts:
                    parts.append(f"It goes to {host}, on the same untrusted domain the "
                                 "email came from (see the sender address).")
            elif not parts or not generic:
                parts.append(description)
            if urlsplit(link_url).scheme == "http":
                parts.append("It also uses unencrypted http://.")
            add(KIND_LINK, "Where the link really goes", " ".join(parts), [link_text or link_url])

    if attachment_name:
        explanation = attachment_explanation(attachment_name)
        if explanation:
            add(KIND_ATTACHMENT, "Dangerous attachment", explanation, [attachment_name])

    text = f"{subject}\n{_plain(body_html)}"
    greeting = find_phrases(GREETING_PATTERNS, text)
    if greeting:
        add(KIND_GREETING, "Generic greeting",
            f"'{greeting[0]}' - the sender does not seem to know who you are.", greeting)
    pressure = find_phrases(PRESSURE_PATTERNS, text)
    if pressure:
        add(KIND_PRESSURE, "Pressure and deadlines",
            "Words like " + ", ".join(f"'{p}'" for p in pressure[:3])
            + " push you to act before you check.", pressure)
    request = find_phrases(REQUEST_PATTERNS, text)
    if request:
        add(KIND_REQUEST, "Unusual request",
            "It asks for " + ", ".join(f"'{r}'" for r in request[:3])
            + " - passwords, money and security switches are not requested by email.", request)
    return flags


def _trusted(domain: str, trusted: tuple[str, ...]) -> bool:
    domain = registrable_domain(domain) or ""
    return any(domain == t or domain.endswith("." + t) for t in trusted)


# ---------------------------------------------------------------------------
# Rendering the annotated replay
# ---------------------------------------------------------------------------
def _mark(number: int) -> str:
    return f"<sup style='{MARK}'>[{number}]</sup>"


def _highlight_text(fragment: str, excerpts: list[tuple[str, int]]) -> str:
    """Highlight the first occurrence of each excerpt (case-insensitive) in an
    HTML fragment, only in text between tags. The fragment is re-split after
    every excerpt so inserted markup is never matched."""
    for excerpt, number in excerpts:
        pattern = re.compile(re.escape(html.escape(excerpt, quote=False)), re.IGNORECASE)
        parts = _TAG_SPLIT.split(fragment)
        for i, part in enumerate(parts):
            if part.startswith("<"):
                continue
            new, hits = pattern.subn(
                lambda m, n=number: f"<span style='{HIGHLIGHT}'>{m.group(0)}</span>{_mark(n)}",
                part, count=1)
            if hits:
                parts[i] = new
                break
        fragment = "".join(parts)
    return fragment


def render_replay(*, sender_name: str, sender_address: str, subject: str, body_html: str,
                  link_text: str | None, link_url: str | None, attachment_name: str | None,
                  flags: list[RedFlag]) -> str:
    """The email as HTML with every red flag highlighted and numbered.

    ``body_html`` may contain the inbox's ``<a href>`` anchor; it is replaced
    by plain text showing the visible text and the real destination, so the
    replay has nothing clickable.
    """
    by_kind = {f.kind: f for f in flags}

    def maybe(kind: str, text: str) -> str:
        flag = by_kind.get(kind)
        escaped = html.escape(text)
        if flag is None:
            return escaped
        return f"<span style='{HIGHLIGHT}'>{escaped}</span>{_mark(flag.number)}"

    wording = [(e, f.number) for f in flags
               if f.kind in (KIND_PRESSURE, KIND_REQUEST, KIND_GREETING) for e in f.excerpts]

    header = [
        f"<b>From:</b> {html.escape(sender_name)} &lt;{maybe(KIND_SENDER, sender_address)}&gt;",
        f"<b>Subject:</b> {_highlight_text(html.escape(subject), wording)}",
    ]
    if attachment_name:
        header.append(f"<b>Attachment:</b> &#128206; {maybe(KIND_ATTACHMENT, attachment_name)}")

    def link_replacement(m: re.Match) -> str:
        visible = html.unescape(m.group(1))
        shown = maybe(KIND_LINK, visible)
        target = html.escape(link_url or "")
        return (f"<u style='color:#1d4ed8'>{shown}</u> <span style='color:#64748b; "
                f"font-size:9pt'>(really goes to {target})</span>")

    body = _ANCHOR.sub(link_replacement, body_html or "")
    if link_url and "{link}" in body:
        body = body.replace("{link}", link_replacement(
            re.match(r"(.*)", html.escape(link_text or link_url))))
    body = _highlight_text(body, wording)
    return ("<div style='font-size:10pt'>" + "<br>".join(header)
            + "<hr style='border:0; border-top:1px solid #e2e8f0'>" + body + "</div>")


@dataclass(frozen=True)
class Replay:
    html: str
    flags: tuple[RedFlag, ...]

    @property
    def habits(self) -> list[str]:
        seen: list[str] = []
        for f in self.flags:
            if f.habit not in seen:
                seen.append(f.habit)
        return seen


def replay(*, sender_name: str, sender_address: str, subject: str, body_html: str,
           link_text: str | None, link_url: str | None, attachment_name: str | None,
           annotate: bool = True) -> Replay:
    """Analyse and render in one call. ``annotate=False`` renders a genuine
    email plainly (its cues are explained by its hand-written indicators)."""
    kwargs = dict(sender_name=sender_name, sender_address=sender_address, subject=subject,
                  body_html=body_html, link_text=link_text, link_url=link_url,
                  attachment_name=attachment_name)
    flags = analyse(**kwargs) if annotate else []
    return Replay(render_replay(**kwargs, flags=flags), tuple(flags))
