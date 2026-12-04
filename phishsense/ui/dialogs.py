"""Dialogs: errors, the teachable moment, session review, quiz, account."""

from __future__ import annotations

import html
import time

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QRadioButton,
    QScrollArea,
    QTextBrowser,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from phishsense import config
from phishsense.services import facade
from phishsense.ui import theme
from phishsense.ui.context import USER_ERRORS, AppContext
from phishsense.ui.widgets import Card, badge, label


def show_error(parent: QWidget | None, exc: Exception, details: str | None = None) -> None:
    if isinstance(exc, USER_ERRORS):
        QMessageBox.warning(parent, "PhishSense", str(exc))
        return
    box = QMessageBox(QMessageBox.Icon.Critical, "PhishSense",
                      "Something went wrong. Your earlier actions are saved.", parent=parent)
    box.setDetailedText(details or repr(exc))
    box.exec()


def _bullets(items) -> str:
    return "<ul>" + "".join(f"<li>{html.escape(i)}</li>" for i in items) + "</ul>"


# ---------------------------------------------------------------------------
def _rich_label(text: str) -> QLabel:
    widget = label(theme.rich(text), wrap=True)
    widget.setTextFormat(Qt.TextFormat.RichText)
    return widget


class ReplayDialog(QDialog):
    """The red-flag replay: the email shown again with every red flag
    highlighted in place and numbered, what each one means, the habit that
    catches it, and the trainer's notes (DESIGN.md section 15).

    ``email`` is an InboxEmail or a ReviewRow (both carry the email's parts).
    """

    def __init__(self, email, intro_title: str, intro_html: str, colour: str,
                 parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Red-flag replay" if email.is_phishing else "Simulation")
        self.resize(860, 760)
        self.replay = facade.replay(email)

        outer = QVBoxLayout(self)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        content = QWidget()
        col = QVBoxLayout(content)
        scroll.setWidget(content)
        outer.addWidget(scroll)

        title = label(intro_title, "PageTitle")
        title.setStyleSheet(f"color: {colour};")
        col.addWidget(title)
        col.addWidget(_rich_label(intro_html))

        heading = ("Here is the same email again. Each red flag is highlighted and numbered:"
                   if email.is_phishing else "The email:")
        col.addWidget(label(heading, "CardTitle"))
        self.view = QTextBrowser()
        self.view.setOpenLinks(False)
        self.view.setOpenExternalLinks(False)
        self.view.setHtml(self.replay.html)
        self.view.setMinimumHeight(260)
        col.addWidget(self.view)

        if self.replay.flags:
            flags = Card("Red flags")
            for f in self.replay.flags:
                flags.body.addWidget(_rich_label(
                    f"<b style='color:{theme.BAD}'>[{f.number}] {html.escape(f.title)}</b> - "
                    f"{html.escape(f.detail)}"))
            col.addWidget(flags)
            habits = Card("Next time")
            habits.body.addWidget(_rich_label(_bullets(self.replay.habits)))
            col.addWidget(habits)
        notes = Card("Trainer's notes" if email.is_phishing else "Why it is genuine")
        notes.body.addWidget(_rich_label(_bullets(email.indicators)))
        col.addWidget(notes)
        col.addStretch()

        ok = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok)
        ok.accepted.connect(self.accept)
        outer.addWidget(ok)


class ConsequenceDialog(ReplayDialog):
    """Shown right after a link click or attachment open (teachable moment)."""

    def __init__(self, email: facade.InboxEmail, event_type: str, parent: QWidget | None = None):
        what = (f"the link to <code>{html.escape(email.link_url or '')}</code>"
                if event_type == config.EVENT_LINK_CLICK
                else f"the attachment <code>{html.escape(email.attachment_name or '')}</code>")
        if email.is_phishing:
            super().__init__(
                email, "This was a simulated phishing email",
                f"You opened {what}. In a real attack this could have given the attacker "
                "your password or installed malware. Nothing was opened here. Take a minute "
                "to see what you could have noticed.", theme.BAD, parent)
        else:
            super().__init__(
                email, "This email was genuine",
                f"You opened {what}. That was safe this time. In the simulation nothing "
                "is opened.", theme.GOOD, parent)


# ---------------------------------------------------------------------------
_DECISIONS = {
    config.DECISION_CLICKED: "Clicked / opened",
    config.DECISION_REPORTED: "Reported",
    config.DECISION_MARKED_SAFE: "Marked safe",
    config.DECISION_IGNORED: "No action",
}


def _verdict(row: facade.ReviewRow) -> tuple[str, str]:
    if row.correct is None:
        return "Neutral", theme.SLATE
    if row.correct:
        return "Correct", theme.GOOD
    if row.is_phishing and row.decision == config.DECISION_IGNORED:
        return "Missed", theme.WARN
    return "Wrong", theme.BAD


class ResultsDialog(QDialog):
    """Per-email review, the model output and the new training plan."""

    def __init__(self, result: facade.ResultView, parent: QWidget | None = None):
        super().__init__(parent)
        self.setWindowTitle("Session review")
        self.resize(980, 720)
        outer = QVBoxLayout(self)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        col = QVBoxLayout(content)
        scroll.setWidget(content)
        outer.addWidget(scroll)

        headline = ("You compromised at least one phishing email in this session."
                    if result.failed else "No phishing email got through. Well done.")
        col.addWidget(label("Session review", "PageTitle"))
        col.addWidget(label(
            f"{headline}  Phishing emails: {result.phishing_total}, reported "
            f"{result.phishing_reported}, clicked/opened {result.phishing_compromised}.",
            wrap=True))

        col.addWidget(self._filter_card(result))

        col.addWidget(label("Double-click an email to replay it with its red flags highlighted.",
                            "Muted"))
        self.result = result
        self.tree = tree = QTreeWidget()
        tree.setHeaderLabels(["#", "From", "Subject", "Type", "Filter", "Your action", "Result"])
        tree.setRootIsDecorated(True)
        tree.setMinimumHeight(300)
        tree.itemDoubleClicked.connect(self._on_double_click)
        for index, row in enumerate(result.rows):
            verdict, colour = _verdict(row)
            item = QTreeWidgetItem([
                str(row.position + 1), f"{row.sender_name} <{row.sender_address}>",
                row.subject, row.category_label, _FILTER_TEXT[row.gateway_verdict],
                _DECISIONS[row.decision], verdict,
            ])
            item.setData(0, Qt.ItemDataRole.UserRole, index)
            item.setForeground(6, QBrush(QColor(colour)))
            heading = "Red flags:" if row.is_phishing else "Why it is genuine:"
            tree.addTopLevelItem(item)
            for text in (heading, *[f"• {t}" for t in row.indicators]):
                child = QTreeWidgetItem(item, [text])
                child.setFirstColumnSpanned(True)   # explanations use the full width
                if text == heading:
                    child.setForeground(0, QBrush(QColor(theme.SLATE)))
            if row.correct is False:                 # mistakes open with their red flags
                item.setExpanded(True)
        for column, width in enumerate([40, 215, 215, 135, 75, 115, 70]):
            tree.setColumnWidth(column, width)
        col.addWidget(tree)

        model = Card("Behaviour analysis")
        p = result.prediction
        row = QHBoxLayout()
        row.addWidget(badge(p.profile, theme.PROFILE_COLOURS[p.profile]))
        row.addWidget(badge(f"{p.risk_level} risk - {p.probability:.0%}",
                            theme.RISK_COLOURS[p.risk_level]))
        row.addStretch()
        model.body.addLayout(row)
        model.body.addWidget(label(p.description, wrap=True))
        if result.level_changes:
            changes = ", ".join(
                f"{c.vector_label} {c.old}→{c.new} ({c.correct}/{c.total})"
                for c in result.level_changes)
            model.body.addWidget(label(f"Difficulty levels: {changes}", "Muted", wrap=True))
        model.body.addWidget(label(
            "The profile comes from K-Means clustering and the risk from a Random Forest, "
            "trained on synthetic behaviour data plus sessions recorded in this installation. "
            "They support training decisions; they are not a judgement of you.",
            "Disclaimer", wrap=True))
        col.addWidget(model)

        plan = Card("Your training plan")
        if result.new_training:
            for a in result.new_training:
                prefix = "REQUIRED - " if a.mandatory else ""
                title = label(f"{prefix}{a.title}  ({a.topic_label}, level {a.level})")
                title.setStyleSheet("font-weight: 600;" + (f"color: {theme.BAD};" if a.mandatory else ""))
                plan.body.addWidget(title)
                plan.body.addWidget(label(a.reason, "Muted", wrap=True))
        else:
            plan.body.addWidget(label("No new training this time. Keep it up.", "Muted"))
        col.addWidget(plan)

        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.accept)
        outer.addWidget(close)

    @staticmethod
    def _filter_card(result: facade.ResultView) -> Card:
        """How the mail gateway and the trainee shared the work this session."""
        card = Card("The mail filter and you")
        phishing = [r for r in result.rows if r.is_phishing]
        flagged = sum(1 for r in phishing if r.gateway_verdict != config.GATEWAY_CLEAN)
        unflagged = [r for r in phishing if r.gateway_verdict == config.GATEWAY_CLEAN]
        caught = sum(1 for r in unflagged if r.decision == config.DECISION_REPORTED)
        if result.kind == config.SESSION_KIND_BASELINE:
            first = ("This was your baseline, shown without banners to measure you alone. "
                     f"The filter still kept {result.spam_caught} obvious phishing email(s) "
                     "in Spam.")
        else:
            first = (f"The filter kept {result.spam_caught} email(s) in Spam and put a "
                     f"warning banner on {flagged} of the {len(phishing)} phishing email(s) "
                     "that reached you.")
        text = (f"{first} <b>{len(unflagged)} phishing email(s) had nothing a filter could "
                f"catch</b> - only you could stop them. You reported {caught} of those.")
        if result.newly_blocked:
            text += ("<br><br><b>Your reports protect others:</b> "
                     + ", ".join(f"<code>{html.escape(d)}</code>" for d in result.newly_blocked)
                     + (" is" if len(result.newly_blocked) == 1 else " are")
                     + " now on the filter's blocklist, so colleagues who get mail from "
                     "there will see a red warning.")
        card.body.addWidget(_rich_label(text))
        return card

    def _on_double_click(self, item: QTreeWidgetItem, _column: int) -> None:
        while item.parent() is not None:
            item = item.parent()
        row = self.result.rows[item.data(0, Qt.ItemDataRole.UserRole)]
        self.open_replay(row)

    def open_replay(self, row: facade.ReviewRow) -> None:
        verdict, colour = _verdict(row)
        if row.is_phishing:
            intro = ("Phishing email. " + {
                "Correct": "You reported it - well spotted. These are the signs you used.",
                "Missed": "You left it without reporting it. These are the signs to look for.",
            }.get(verdict, "You fell for it. These are the signs you could have noticed."))
            title = "Red-flag replay"
        else:
            intro = "Genuine email. " + ("You treated it correctly." if verdict == "Correct"
                                         else "This one was safe.")
            title = "Genuine email"
        ReplayDialog(row, title, intro, colour, self).exec()


_FILTER_TEXT = {
    config.GATEWAY_CLEAN: "-",
    config.GATEWAY_WARNING: "Warning",
    config.GATEWAY_DANGER: "Dangerous",
    config.GATEWAY_SPAM: "Spam",
}


# ---------------------------------------------------------------------------
class QuizDialog(QDialog):
    """One question at a time; instant feedback after each answer."""

    def __init__(self, ctx: AppContext, view: facade.QuizView, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx, self.view = ctx, view
        self.index = 0
        self.correct = 0
        self.outcome = None
        self._shown_at = time.monotonic()
        self.setWindowTitle(f"Quiz - {view.title}")
        self.setMinimumSize(640, 460)

        col = QVBoxLayout(self)
        self.counter = label("", "Muted")
        self.prompt = label("", wrap=True)
        self.prompt.setTextFormat(Qt.TextFormat.RichText)
        self.prompt.setStyleSheet("font-size: 11pt;")
        col.addWidget(self.counter)
        col.addWidget(self.prompt)
        self.options_box = QVBoxLayout()
        col.addLayout(self.options_box)
        self.group = QButtonGroup(self)
        self.feedback = label("", wrap=True)
        self.feedback.setTextFormat(Qt.TextFormat.RichText)
        col.addWidget(self.feedback)
        col.addStretch()
        self.button = QPushButton("Check answer")
        self.button.setObjectName("Primary")
        self.button.clicked.connect(self._on_button)
        col.addWidget(self.button, alignment=Qt.AlignmentFlag.AlignRight)
        self._show_question()

    @property
    def question(self) -> facade.QuestionView:
        return self.view.questions[self.index]

    def _show_question(self) -> None:
        q = self.question
        self.counter.setText(f"Question {self.index + 1} of {len(self.view.questions)}")
        self.prompt.setText(theme.rich(q.prompt))
        for button in self.group.buttons():
            self.group.removeButton(button)
            button.deleteLater()
        for i, option in enumerate(q.options):
            radio = QRadioButton(option)
            self.group.addButton(radio, i)
            self.options_box.addWidget(radio)
        self.feedback.setText("")
        self.feedback.setStyleSheet("")
        self.button.setText("Check answer")
        self._shown_at = time.monotonic()

    def answer(self, chosen: int) -> facade.quiz.AnswerFeedback | None:
        """Submit ``chosen`` for the current question and show the feedback."""
        elapsed = int((time.monotonic() - self._shown_at) * 1000)
        result = self.ctx.try_call(self, facade.answer_question, self.ctx.user_id, self.view,
                                   self.question.id, chosen, elapsed)
        if result is None:
            return None
        self.correct += result.correct
        for button in self.group.buttons():
            button.setEnabled(False)
        verdict = "Correct." if result.correct else (
            f"Not quite. The answer is: <b>{html.escape(result.correct_option)}</b>")
        colour, background = (theme.GOOD, "#dcfce7") if result.correct else (theme.BAD, "#fee2e2")
        self.feedback.setText(f"<b style='color:{colour}'>{verdict}</b><br>{result.explanation}")
        self.feedback.setStyleSheet(f"background: {background}; border-radius: 8px; padding: 10px;")
        last = self.index == len(self.view.questions) - 1
        self.button.setText("See result" if last else "Next question")
        return result

    def _on_button(self) -> None:
        text = self.button.text()
        if text == "Check answer":
            if self.group.checkedId() < 0:
                self.feedback.setText("Choose an answer first.")
                return
            self.answer(self.group.checkedId())
        elif text == "Next question":
            self.index += 1
            self._show_question()
        elif text == "See result":
            self.finish()
        else:
            self.accept()

    def finish(self) -> facade.quiz.QuizOutcome | None:
        outcome = self.ctx.try_call(self, facade.finish_quiz, self.ctx.user_id, self.view)
        if outcome is None:
            return None
        self.outcome = outcome
        for button in self.group.buttons():
            button.hide()
        self.counter.setText("Quiz complete")
        self.prompt.setText(f"You scored <b>{outcome.correct} / {outcome.total}</b> "
                            f"({outcome.score:.0%}).")
        if outcome.passed:
            self.feedback.setText("Passed - this training is complete.")
            self.feedback.setStyleSheet("background: #dcfce7; border-radius: 8px; padding: 10px;")
        else:
            self.feedback.setText(
                f"You need {config.QUIZ_PASS_SCORE:.0%} to pass. Review the lesson and try "
                "again - you will get a different set of questions.")
            self.feedback.setStyleSheet("background: #fef3c7; border-radius: 8px; padding: 10px;")
        self.button.setText("Close")
        return outcome


# ---------------------------------------------------------------------------
class AccountDialog(QDialog):
    def __init__(self, ctx: AppContext, parent: QWidget | None = None):
        super().__init__(parent)
        self.ctx = ctx
        self.setWindowTitle("Account settings")
        self.setMinimumWidth(420)
        col = QVBoxLayout(self)

        profile = QFormLayout()
        self.full_name = QLineEdit(ctx.user.full_name)
        self.department = QComboBox()
        self.department.addItems(config.DEPARTMENTS)
        self.department.setCurrentText(ctx.user.department)
        save = QPushButton("Save profile")
        save.clicked.connect(self._save_profile)
        profile.addRow("Username", label(ctx.user.username))
        profile.addRow("Full name", self.full_name)
        profile.addRow("Department", self.department)
        profile.addRow("", save)
        col.addLayout(profile)

        col.addWidget(label("Change password", "CardTitle"))
        pw = QFormLayout()
        self.current = QLineEdit()
        self.new = QLineEdit()
        self.confirm = QLineEdit()
        for field in (self.current, self.new, self.confirm):
            field.setEchoMode(QLineEdit.EchoMode.Password)
        change = QPushButton("Change password")
        change.clicked.connect(self._change_password)
        pw.addRow("Current", self.current)
        pw.addRow("New", self.new)
        pw.addRow("Confirm new", self.confirm)
        pw.addRow("", change)
        col.addLayout(pw)

        close = QDialogButtonBox(QDialogButtonBox.StandardButton.Close)
        close.rejected.connect(self.reject)
        col.addWidget(close)

    def _save_profile(self) -> None:
        user = self.ctx.try_call(self, facade.update_profile, self.ctx.user_id,
                                 full_name=self.full_name.text(),
                                 department=self.department.currentText())
        if user is not None:
            self.ctx.user = user
            QMessageBox.information(self, "PhishSense", "Profile saved.")

    def _change_password(self) -> None:
        if self.new.text() != self.confirm.text():
            QMessageBox.warning(self, "PhishSense", "The new passwords do not match.")
            return
        try:
            self.ctx.call(facade.change_password, self.ctx.user_id,
                          self.current.text(), self.new.text())
        except USER_ERRORS as exc:
            QMessageBox.warning(self, "PhishSense", str(exc))
            return
        for field in (self.current, self.new, self.confirm):
            field.clear()
        QMessageBox.information(self, "PhishSense", "Password changed.")
