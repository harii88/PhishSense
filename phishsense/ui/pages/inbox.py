"""The simulated inbox: a webmail-style client where behaviour is observed
(DESIGN.md sections 4 and 14).

Layout (like a familiar webmail client): folders on the left (Inbox, Spam),
a search box, the message list with sender avatars, previews and banners, and
the reading pane with the mail gateway's warning banner.

What is recorded and when
-------------------------
* selecting an email                 -> ``open``
* opening the sender details         -> ``sender_inspect``
* pointer enters a link              -> hover timer starts (nothing stored yet)
* pointer leaves the link            -> ``link_hover`` with the duration
* clicking the link                  -> the running hover is stored *first*,
                                        then ``link_click``
* attachment button                  -> ``attachment_open``
* Report phishing / Mark as safe     -> ``report`` / ``mark_safe``

Each event is committed immediately in its own transaction, so a crash loses
nothing already done. Hovers are only tracked until the email has a
decision; after that they cannot affect the outcome. Nothing in the Spam
folder is recorded or scored: those emails were stopped by the gateway.

Safety: the reading pane is a QTextBrowser with link opening disabled. Links
are only data: the target is displayed in the status line while hovering and
nothing is ever opened, fetched or handed to the operating system.
"""

from __future__ import annotations

import html
import time
from collections.abc import Callable
from zlib import crc32

from PySide6.QtCore import QRect, QSize, Qt, QUrl
from PySide6.QtGui import QBrush, QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTextBrowser,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from phishsense import config
from phishsense.services import facade
from phishsense.ui import theme
from phishsense.ui.context import AppContext
from phishsense.ui.dialogs import ConsequenceDialog, ResultsDialog, show_error
from phishsense.ui.widgets import Card, label
from phishsense.ui.worker import run_with_progress

DECISION_TEXT = {
    config.DECISION_CLICKED: "Opened link / attachment",
    config.DECISION_REPORTED: "Reported as phishing",
    config.DECISION_MARKED_SAFE: "Marked as safe",
}
HOVER_HINT = "Hover over a link to see where it really goes."
ROW_ROLE = Qt.ItemDataRole.UserRole + 1     # dict that the row delegate paints

FOLDER_INBOX, FOLDER_SPAM = 0, 1

AVATAR_COLOURS = ("#1a73e8", "#d93025", "#188038", "#e37400", "#9334e6", "#007b83",
                  "#c5221f", "#3949ab", "#5f6368", "#b06000")

# Banner text and colours (background, border, text) per gateway verdict.
BANNERS = {
    config.GATEWAY_WARNING: ("Be careful with this message",
                             "The mail filter found warning signs, but could not be sure.",
                             ("#fef7e0", "#f9ab00", "#7a4f01")),
    config.GATEWAY_DANGER: ("This message seems dangerous",
                            "Its sender or link was reported as phishing in your organisation.",
                            ("#fce8e6", "#d93025", "#a50e0e")),
    config.GATEWAY_SPAM: ("Why is this message in Spam?",
                          "The mail filter quarantined it before it reached your inbox. "
                          "Links and attachments are disabled.",
                          ("#f1f3f4", "#80868b", "#3c4043")),
}
VERDICT_CHIPS = {
    config.GATEWAY_WARNING: ("⚠ Be careful", "#fef7e0", "#7a4f01"),
    config.GATEWAY_DANGER: ("⛔ Dangerous", "#fce8e6", "#a50e0e"),
    config.GATEWAY_SPAM: ("Spam", "#f1f3f4", "#3c4043"),
}
STATUS_CHIPS = {
    config.DECISION_CLICKED: ("Opened", "#fef3c7", "#92400e"),
    config.DECISION_REPORTED: ("⚑ Reported", "#fee2e2", "#991b1b"),
    config.DECISION_MARKED_SAFE: ("✓ Safe", "#dcfce7", "#166534"),
}


def avatar_colour(name: str) -> str:
    return AVATAR_COLOURS[crc32(name.encode("utf-8")) % len(AVATAR_COLOURS)]


def initial(name: str) -> str:
    return next((c.upper() for c in name if c.isalnum()), "?")


# ---------------------------------------------------------------------------
class MailRowDelegate(QStyledItemDelegate):
    """Paints a message-list row: avatar, sender, time, subject + preview,
    and chips for the decision, the gateway banner and an attachment."""

    HEIGHT = 78

    def sizeHint(self, option: QStyleOptionViewItem, index) -> QSize:
        return QSize(option.rect.width(), self.HEIGHT)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index) -> None:
        row = index.data(ROW_ROLE)
        if not row:
            return super().paint(painter, option, index)
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        r = option.rect
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hovered = bool(option.state & QStyle.StateFlag.State_MouseOver)
        background = "#d3e3fd" if selected else "#f2f6fc" if hovered else \
            ("#ffffff" if row["unread"] else "#f6f8fc")
        painter.fillRect(r, QColor(background))
        painter.setPen(QPen(QColor(theme.BORDER)))
        painter.drawLine(r.left(), r.bottom(), r.right(), r.bottom())

        # Avatar
        size = 34
        circle = QRect(r.left() + 12, r.top() + 12, size, size)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QBrush(QColor(avatar_colour(row["sender"]))))
        painter.drawEllipse(circle)
        font = QFont(option.font)
        font.setBold(True)
        font.setPointSizeF(11)
        painter.setFont(font)
        painter.setPen(QColor("white"))
        painter.drawText(circle, Qt.AlignmentFlag.AlignCenter, initial(row["sender"]))

        left = r.left() + 58
        right = r.right() - 10
        weight = QFont.Weight.Bold if row["unread"] else QFont.Weight.Normal

        # Line 1: sender ... time
        font = QFont(option.font)
        font.setWeight(weight)
        painter.setFont(font)
        painter.setPen(QColor(theme.TEXT))
        time_width = painter.fontMetrics().horizontalAdvance(row["time"]) + 4
        painter.drawText(QRect(right - time_width, r.top() + 8, time_width, 18),
                         Qt.AlignmentFlag.AlignRight, row["time"])
        sender = painter.fontMetrics().elidedText(row["sender"], Qt.TextElideMode.ElideRight,
                                                  right - time_width - left - 8)
        painter.drawText(QRect(left, r.top() + 8, right - left, 18), Qt.AlignmentFlag.AlignLeft,
                         sender)

        # Line 2: subject - preview
        metrics = painter.fontMetrics()
        subject = metrics.elidedText(row["subject"], Qt.TextElideMode.ElideRight, right - left)
        painter.drawText(QRect(left, r.top() + 28, right - left, 18), Qt.AlignmentFlag.AlignLeft,
                         subject)
        used = metrics.horizontalAdvance(subject)
        font = QFont(option.font)
        painter.setFont(font)
        painter.setPen(QColor(theme.SLATE))
        rest = right - left - used - 6
        if rest > 40 and row["snippet"]:
            preview = painter.fontMetrics().elidedText(" - " + row["snippet"],
                                                       Qt.TextElideMode.ElideRight, rest)
            painter.drawText(QRect(left + used + 2, r.top() + 28, rest, 18),
                             Qt.AlignmentFlag.AlignLeft, preview)

        # Line 3: chips
        x = left
        chips = []
        if row.get("status") in STATUS_CHIPS:
            chips.append(STATUS_CHIPS[row["status"]])
        if row.get("verdict") in VERDICT_CHIPS:
            chips.append(VERDICT_CHIPS[row["verdict"]])
        if row.get("attachment"):
            chips.append((f"\U0001F4CE {row['attachment']}", "#f1f3f4", "#3c4043"))
        small = QFont(option.font)
        small.setPointSizeF(8)
        painter.setFont(small)
        for text, bg, fg in chips:
            width = painter.fontMetrics().horizontalAdvance(text) + 14
            if x + width > right:
                break
            chip = QRect(x, r.top() + 50, width, 18)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QBrush(QColor(bg)))
            painter.drawRoundedRect(chip, 9, 9)
            painter.setPen(QColor(fg))
            painter.drawText(chip, Qt.AlignmentFlag.AlignCenter, text)
            x += width + 6
        painter.restore()


def _mail_list(name: str) -> QListWidget:
    widget = QListWidget()
    widget.setObjectName(name)
    widget.setMinimumWidth(320)
    widget.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    widget.setItemDelegate(MailRowDelegate(widget))
    widget.setMouseTracking(True)
    return widget


# ---------------------------------------------------------------------------
class InboxPage(QWidget):
    def __init__(self, ctx: AppContext, navigate: Callable[[str], None]):
        super().__init__()
        self.ctx = ctx
        self.navigate = navigate
        self.view: facade.SessionView | None = None
        self.current: facade.InboxEmail | None = None
        self.current_spam: facade.SpamEmail | None = None
        self.decisions: dict[int, str] = {}
        self.opened: set[int] = set()
        self._hover_start: float | None = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 20, 24, 20)
        top = QHBoxLayout()
        top.addWidget(label("Simulated inbox", "PageTitle"))
        top.addSpacing(16)
        self.search = QLineEdit()
        self.search.setObjectName("SearchBox")
        self.search.setPlaceholderText("\U0001F50D  Search mail")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._apply_search)
        top.addWidget(self.search, 1)
        top.addSpacing(12)
        self.progress = label("", "Muted")
        top.addWidget(self.progress)
        self.finish_button = QPushButton("Finish session")
        self.finish_button.setObjectName("Primary")
        self.finish_button.clicked.connect(self.finish)
        top.addWidget(self.finish_button)
        outer.addLayout(top)

        self.modes = QStackedWidget()
        self.modes.addWidget(self._start_panel())
        self.modes.addWidget(self._mail_client())
        outer.addWidget(self.modes, 1)

    # ------------------------------------------------------------- layout
    def _start_panel(self) -> QWidget:
        panel = QWidget()
        col = QVBoxLayout(panel)
        card = Card()
        self.start_title = label("", "PageTitle")
        self.start_text = label("", wrap=True)
        self.start_button = QPushButton("Start simulation")
        self.start_button.setObjectName("Primary")
        self.start_button.clicked.connect(self.start)
        card.body.addWidget(self.start_title)
        card.body.addWidget(self.start_text)
        card.body.addSpacing(8)
        card.body.addWidget(self.start_button, alignment=Qt.AlignmentFlag.AlignLeft)
        col.addWidget(card)

        how = Card("How your mail is protected")
        explanation = label(
            "Like a real company, PhishSense puts a mail filter in front of your inbox. It "
            "moves known phishing to <b>Spam</b>, adds a <b>yellow</b> banner when it sees "
            "warning signs, and a <b>red</b> banner when colleagues have reported the sender. "
            "Well-made phishing has nothing a filter can catch, so it arrives with no banner "
            "at all - that is the part only you can stop. Every phishing email you report "
            "is added to the filter, which protects everyone else.<br><br>"
            "Your first session (the baseline) is shown without banners, so it measures you "
            "alone.", wrap=True)
        explanation.setTextFormat(Qt.TextFormat.RichText)
        how.body.addWidget(explanation)
        col.addWidget(how)
        col.addStretch()
        return panel

    def _mail_client(self) -> QWidget:
        splitter = QSplitter()

        self.folders = QListWidget()
        self.folders.setObjectName("FolderList")
        self.folders.setFixedWidth(170)
        self.folders.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        for text in ("\U0001F4E5  Inbox", "\U0001F6AB  Spam"):
            self.folders.addItem(text)
        self.folders.currentRowChanged.connect(self._on_folder)
        splitter.addWidget(self.folders)

        self.lists = QStackedWidget()
        self.message_list = _mail_list("MessageList")
        self.message_list.currentItemChanged.connect(self._on_select)
        self.spam_list = _mail_list("MessageList")
        self.spam_list.currentItemChanged.connect(self._on_spam_select)
        self.lists.addWidget(self.message_list)
        self.lists.addWidget(self.spam_list)
        splitter.addWidget(self.lists)

        pane = QWidget()
        pane.setObjectName("ReadingPane")
        col = QVBoxLayout(pane)
        col.setContentsMargins(16, 4, 4, 0)
        self.subject = label("", "MailSubject", wrap=True)
        col.addWidget(self.subject)

        self.banner = label("", "MailBanner", wrap=True)
        self.banner.setTextFormat(Qt.TextFormat.RichText)
        self.banner.setVisible(False)
        col.addWidget(self.banner)

        sender_row = QHBoxLayout()
        self.avatar = label("")
        self.avatar.setFixedSize(40, 40)
        self.avatar.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sender_row.addWidget(self.avatar)
        who = QVBoxLayout()
        who.setSpacing(0)
        self.sender_name = label("")
        self.sender_name.setStyleSheet("font-weight: 600;")
        self.details_button = QToolButton()
        self.details_button.setObjectName("DetailsButton")
        self.details_button.setText("to me ▾")
        self.details_button.setToolTip("Show the sender's real address")
        self.details_button.setCheckable(True)
        self.details_button.toggled.connect(self._on_details)
        who.addWidget(self.sender_name)
        who.addWidget(self.details_button, alignment=Qt.AlignmentFlag.AlignLeft)
        sender_row.addLayout(who)
        sender_row.addStretch()
        self.received = label("", "Muted")
        sender_row.addWidget(self.received, alignment=Qt.AlignmentFlag.AlignTop)
        col.addLayout(sender_row)
        self.sender_address = label("", "SenderDetails", wrap=True)
        self.sender_address.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        col.addWidget(self.sender_address)

        self.attachment_button = QPushButton()
        self.attachment_button.setObjectName("Attachment")
        self.attachment_button.clicked.connect(self._on_attachment)
        col.addWidget(self.attachment_button, alignment=Qt.AlignmentFlag.AlignLeft)

        self.body = QTextBrowser()
        self.body.setObjectName("MailBody")
        self.body.setOpenLinks(False)
        self.body.setOpenExternalLinks(False)
        self.body.highlighted.connect(self._on_highlighted)
        self.body.anchorClicked.connect(self._on_link_clicked)
        col.addWidget(self.body, 1)

        self.link_status = label(HOVER_HINT, "StatusBarLink")
        col.addWidget(self.link_status)

        actions = QHBoxLayout()
        self.report_button = QPushButton("⚑  Report phishing")
        self.report_button.setObjectName("Danger")
        self.report_button.setToolTip("Report this email to the security team and the mail filter")
        self.report_button.clicked.connect(lambda: self._decide(config.EVENT_REPORT))
        self.safe_button = QPushButton("✓  Mark as safe")
        self.safe_button.setObjectName("Safe")
        self.safe_button.clicked.connect(lambda: self._decide(config.EVENT_MARK_SAFE))
        self.decision_label = label("", "Muted", wrap=True)
        actions.addWidget(self.report_button)
        actions.addWidget(self.safe_button)
        actions.addSpacing(12)
        actions.addWidget(self.decision_label, 1)
        col.addLayout(actions)

        splitter.addWidget(pane)
        splitter.setStretchFactor(2, 1)
        splitter.setSizes([170, 380, 760])
        return splitter

    # ------------------------------------------------------------ lifecycle
    def refresh(self) -> None:
        if self.view is not None:
            return
        data = self.ctx.try_call(self, facade.dashboard, self.ctx.user_id)
        if data is None:
            return
        if data.has_open_session:  # resume where the user left off
            self.start()
            return
        self.modes.setCurrentIndex(0)
        self.finish_button.setVisible(False)
        self.search.setVisible(False)
        self.progress.setText("")
        if data.next_session_kind == config.SESSION_KIND_BASELINE:
            self.start_title.setText("Baseline assessment")
            self.start_text.setText(
                "Your first session has 12 emails, some genuine and some simulated phishing. "
                "Treat them as you would at work: open them, check what you need to, then "
                "report phishing or mark genuine mail as safe. Everyone gets the same "
                "baseline so results can be compared.")
        else:
            self.start_title.setText("Next simulation")
            self.start_text.setText(
                f"{config.SESSION_PHISHING_COUNT + config.SESSION_LEGITIMATE_COUNT} emails "
                "chosen for you, with more of the attack types you find hardest and a "
                "difficulty that follows your performance. The mail filter is active.")
        blocked = bool(data.required_training)
        self.start_button.setEnabled(not blocked)
        if blocked:
            self.start_text.setText(self.start_text.text() + "\n\nComplete your required "
                                    f"training first: {', '.join(data.required_training)}.")

    def start(self) -> None:
        view = self.ctx.try_call(self, facade.start_or_resume, self.ctx.user_id)
        if view is None:
            return
        self.view = view
        self.decisions = {e.id: e.decision for e in view.emails if e.decision}
        self.opened = {e.id for e in view.emails if e.opened}
        self.modes.setCurrentIndex(1)
        self.finish_button.setVisible(True)
        self.search.setVisible(True)

        for widget in (self.message_list, self.spam_list, self.folders):
            widget.blockSignals(True)
        self.message_list.clear()
        for email in view.emails:
            item = QListWidgetItem()
            item.setData(Qt.ItemDataRole.UserRole, email.id)
            self.message_list.addItem(item)
            self._style_item(item, email)
        self.spam_list.clear()
        for i, spam in enumerate(view.spam):
            item = QListWidgetItem(f"{spam.sender_name} - {spam.subject}")
            item.setData(Qt.ItemDataRole.UserRole, spam.code)
            item.setData(ROW_ROLE, dict(sender=spam.sender_name, subject=spam.subject,
                                        snippet=spam.snippet, time=f"07:{12 + i * 9:02d}",
                                        unread=False, status=None, verdict=config.GATEWAY_SPAM,
                                        attachment=spam.attachment_name))
            self.spam_list.addItem(item)
        self.folders.setCurrentRow(FOLDER_INBOX)
        self.lists.setCurrentIndex(FOLDER_INBOX)
        for widget in (self.message_list, self.spam_list, self.folders):
            widget.blockSignals(False)
        self.search.clear()
        self._clear_reader()
        self._update_progress()

    def reset(self) -> None:
        self.flush_hover()
        self.view = None
        self.current = None
        self.current_spam = None
        self.decisions.clear()
        self.opened.clear()
        self.message_list.clear()
        self.spam_list.clear()

    # ---------------------------------------------------------------- helpers
    def _email(self, email_id: int) -> facade.InboxEmail:
        return next(e for e in self.view.emails if e.id == email_id)

    def _received(self, email: facade.InboxEmail) -> str:
        minutes = 8 * 60 + 5 + email.position * 23
        return f"{minutes // 60:02d}:{minutes % 60:02d}"

    def _style_item(self, item: QListWidgetItem, email: facade.InboxEmail) -> None:
        decision = self.decisions.get(email.id)
        unread = email.id not in self.opened
        item.setText(f"{email.sender_name} - {email.subject}")   # accessible name
        font = QFont()
        font.setBold(unread)
        item.setFont(font)
        item.setData(ROW_ROLE, dict(
            sender=email.sender_name, subject=email.subject, snippet=email.snippet,
            time=self._received(email), unread=unread, status=decision,
            verdict=email.gateway_verdict, attachment=email.attachment_name))

    def _update_progress(self) -> None:
        if self.view:
            handled = sum(1 for e in self.view.emails if e.id in self.decisions)
            self.progress.setText(f"{handled} of {len(self.view.emails)} emails handled")
            unread = sum(1 for e in self.view.emails if e.id not in self.opened)
            self.folders.item(FOLDER_INBOX).setText(
                "\U0001F4E5  Inbox" + (f"   {unread}" if unread else ""))
            self.folders.item(FOLDER_SPAM).setText(
                "\U0001F6AB  Spam" + (f"   {len(self.view.spam)}" if self.view.spam else ""))

    def _apply_search(self, text: str) -> None:
        query = text.strip().lower()
        for widget in (self.message_list, self.spam_list):
            for row in range(widget.count()):
                data = widget.item(row).data(ROW_ROLE) or {}
                haystack = " ".join(str(data.get(k) or "") for k in
                                    ("sender", "subject", "snippet", "attachment")).lower()
                widget.setRowHidden(row, bool(query) and query not in haystack)

    def _record(self, event_type: str, value_ms: int | None = None) -> bool:
        if self.view is None or self.current is None:
            return False
        try:
            self.ctx.call(facade.record_event, self.ctx.user_id, self.view.id, self.current.id,
                          event_type, value_ms)
        except Exception as exc:  # noqa: BLE001 - shown to the user, session stays usable
            show_error(self, exc)
            return False
        return True

    def _set_avatar(self, name: str) -> None:
        self.avatar.setText(initial(name))
        self.avatar.setStyleSheet(
            f"background: {avatar_colour(name)}; color: white; border-radius: 20px; "
            "font-weight: 700; font-size: 13pt;")

    def _set_banner(self, verdict: str, reasons: tuple[str, ...]) -> None:
        if verdict not in BANNERS:
            self.banner.setVisible(False)
            return
        title, text, (bg, border, fg) = BANNERS[verdict]
        items = "".join(f"<li>{html.escape(r)}</li>" for r in reasons)
        self.banner.setText(f"<b>{title}</b><br>{text}"
                            + (f"<ul style='margin:4px 0 0 -20px'>{items}</ul>" if items else ""))
        self.banner.setStyleSheet(f"background: {bg}; border: 1px solid {border}; color: {fg}; "
                                  "border-radius: 8px; padding: 10px;")
        self.banner.setVisible(True)

    def _clear_reader(self) -> None:
        self.current = None
        self.current_spam = None
        self.subject.setText("Select an email to read it.")
        for widget in (self.sender_name, self.sender_address, self.received, self.decision_label):
            widget.setText("")
        self.avatar.setVisible(False)
        self.banner.setVisible(False)
        self.sender_address.setVisible(False)
        self.details_button.setVisible(False)
        self.attachment_button.setVisible(False)
        self.body.clear()
        self.link_status.setText(HOVER_HINT)
        for button in (self.report_button, self.safe_button):
            button.setVisible(True)
            button.setEnabled(False)

    def _show_header(self, subject: str, sender_name: str, received: str,
                     attachment: str | None) -> None:
        self.subject.setText(subject)
        self.sender_name.setText(sender_name)
        self._set_avatar(sender_name)
        self.avatar.setVisible(True)
        self.received.setText(received)
        self.details_button.setVisible(True)
        self.details_button.blockSignals(True)
        self.details_button.setChecked(False)
        self.details_button.blockSignals(False)
        self.sender_address.setText("")
        self.sender_address.setVisible(False)
        if attachment:
            self.attachment_button.setText(f"\U0001F4CE  {attachment}")
            self.attachment_button.setVisible(True)
        else:
            self.attachment_button.setVisible(False)

    def _show(self, email: facade.InboxEmail) -> None:
        self.current = email
        self.current_spam = None
        self._show_header(email.subject, email.sender_name, self._received(email),
                          email.attachment_name)
        self._set_banner(email.gateway_verdict, email.gateway_reasons)
        self.body.setHtml(email.body_html)
        self.link_status.setText(HOVER_HINT)
        for button in (self.report_button, self.safe_button):
            button.setVisible(True)
        self._apply_decision_state()

    def _show_spam(self, spam: facade.SpamEmail) -> None:
        self.current = None
        self.current_spam = spam
        self._show_header(spam.subject, spam.sender_name, "quarantined", spam.attachment_name)
        self.attachment_button.setEnabled(False)
        self._set_banner(config.GATEWAY_SPAM, spam.reasons)
        self.body.setHtml(spam.body_html)
        self.link_status.setText("Links in Spam are disabled.")
        for button in (self.report_button, self.safe_button):
            button.setVisible(False)
        self.decision_label.setText(
            "Not part of your score. Why this is phishing: " + " ".join(spam.indicators))

    def _apply_decision_state(self) -> None:
        decided = self.current is not None and self.current.id in self.decisions
        self.report_button.setEnabled(not decided)
        self.safe_button.setEnabled(not decided)
        self.attachment_button.setEnabled(not decided)
        self.decision_label.setText(
            f"Your decision: {DECISION_TEXT[self.decisions[self.current.id]]}. "
            "You will see the full review when you finish the session." if decided else "")

    # ---------------------------------------------------------------- events
    def flush_hover(self) -> None:
        """Store the hover in progress (called before any click or switch)."""
        if self._hover_start is None:
            return
        duration_ms = int((time.monotonic() - self._hover_start) * 1000)
        self._hover_start = None
        if self.current is not None and self.current.id not in self.decisions:
            self._record(config.EVENT_LINK_HOVER, duration_ms)

    def _on_folder(self, row: int) -> None:
        self.flush_hover()
        if row < 0:
            return
        self.lists.setCurrentIndex(row)
        for widget in (self.message_list, self.spam_list):
            widget.blockSignals(True)
            widget.setCurrentRow(-1)
            widget.blockSignals(False)
        self._clear_reader()
        if row == FOLDER_SPAM and self.view is not None and not self.view.spam:
            self.subject.setText("Nothing in Spam.")

    def _on_select(self, item: QListWidgetItem | None, _previous=None) -> None:
        self.flush_hover()
        if item is None or self.view is None:
            self._clear_reader()
            return
        email = self._email(item.data(Qt.ItemDataRole.UserRole))
        self.current = email
        if self._record(config.EVENT_OPEN):
            self.opened.add(email.id)
            self._style_item(item, email)
            self._update_progress()
        self._show(email)

    def _on_spam_select(self, item: QListWidgetItem | None, _previous=None) -> None:
        self.flush_hover()
        if item is None or self.view is None:
            self._clear_reader()
            return
        code = item.data(Qt.ItemDataRole.UserRole)
        self._show_spam(next(s for s in self.view.spam if s.code == code))

    def _on_details(self, shown: bool) -> None:
        shown_email = self.current or self.current_spam
        if shown_email is None:
            return
        self.sender_address.setVisible(shown)
        if shown:
            self.sender_address.setText(f"From: {shown_email.sender_name} "
                                        f"<{shown_email.sender_address}>")
            if self.current is not None and self.current.id not in self.decisions:
                self._record(config.EVENT_SENDER_INSPECT)
        else:
            self.sender_address.setText("")

    def _on_highlighted(self, url: QUrl) -> None:
        if url.isEmpty():
            self.flush_hover()
            self.link_status.setText(
                "Links in Spam are disabled." if self.current_spam else HOVER_HINT)
            return
        self.flush_hover()  # moving straight from one link to another
        suffix = "   (disabled in Spam)" if self.current_spam else ""
        self.link_status.setText(f"Link goes to:  {url.toString()}{suffix}")
        if self.current is not None and self.current.id not in self.decisions:
            self._hover_start = time.monotonic()

    def _on_link_clicked(self, _url: QUrl) -> None:
        self.flush_hover()  # inspection before the click must be stored before it
        if self.current is None or self.current.id in self.decisions:
            return
        self._decide(config.EVENT_LINK_CLICK)

    def _on_attachment(self) -> None:
        self.flush_hover()
        if self.current is not None and self.current.id not in self.decisions:
            self._decide(config.EVENT_ATTACHMENT_OPEN)

    def _decide(self, event_type: str) -> None:
        self.flush_hover()
        email = self.current
        if email is None or email.id in self.decisions:
            return
        if not self._record(event_type):
            return
        decision = {config.EVENT_LINK_CLICK: config.DECISION_CLICKED,
                    config.EVENT_ATTACHMENT_OPEN: config.DECISION_CLICKED,
                    config.EVENT_REPORT: config.DECISION_REPORTED,
                    config.EVENT_MARK_SAFE: config.DECISION_MARKED_SAFE}[event_type]
        self.decisions[email.id] = decision
        self._style_item(self.message_list.currentItem(), email)
        self._apply_decision_state()
        self._update_progress()
        if decision == config.DECISION_CLICKED:
            self.show_consequence(email, event_type)

    def show_consequence(self, email: facade.InboxEmail, event_type: str) -> None:
        """Teachable moment after a click: the red-flag replay (replaced in tests)."""
        ConsequenceDialog(email, event_type, self).exec()

    # ---------------------------------------------------------------- finish
    def confirm_finish(self, unanswered: int) -> bool:
        if unanswered == 0:
            return True
        answer = QMessageBox.question(
            self, "Finish session",
            f"{unanswered} email(s) have no decision yet. They will count as ignored. "
            "Finish anyway?")
        return answer == QMessageBox.StandardButton.Yes

    def finish(self) -> None:
        self.flush_hover()
        if self.view is None:
            return
        unanswered = len(self.view.emails) - len(self.decisions)
        if not self.confirm_finish(unanswered):
            return
        sim_id, user_id = self.view.id, self.ctx.user_id
        run_with_progress(
            self, "Analysing your behaviour and updating your training plan...",
            lambda: self.ctx.call(facade.complete, user_id, sim_id),
            self._on_finished, lambda exc, tb: show_error(self, exc, tb),
        )

    def _on_finished(self, result: facade.ResultView) -> None:
        self.reset()
        self.show_results(result)
        self.navigate("Dashboard")

    def show_results(self, result: facade.ResultView) -> None:
        """Session review (replaced in tests)."""
        ResultsDialog(result, self).exec()
