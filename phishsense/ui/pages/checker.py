"""Check a real email: paste a message you received and see its red flags
(services/checker.py). Nothing is stored or sent; no link is opened."""

from __future__ import annotations

import html

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QHBoxLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from phishsense.services import checker
from phishsense.ui import theme
from phishsense.ui.context import AppContext
from phishsense.ui.widgets import Card, badge, label

VERDICT_COLOURS = {
    checker.LIKELY_PHISHING: theme.BAD,
    checker.SUSPICIOUS: theme.WARN,
    checker.NO_SIGNS: theme.GOOD,
}


class CheckerPage(QWidget):
    def __init__(self, ctx: AppContext):
        super().__init__()
        self.ctx = ctx
        self.report: checker.CheckReport | None = None
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)
        content = QWidget()
        scroll.setWidget(content)
        col = QVBoxLayout(content)
        col.setContentsMargins(24, 20, 24, 20)
        col.setSpacing(14)
        col.addWidget(label("Check an email", "PageTitle"))
        col.addWidget(label(
            "Received something suspicious at work or at home? Paste it here to look for the "
            "same red flags you practise in the simulation. The check runs on this computer: "
            "nothing is saved or sent anywhere, and no link is opened.", "Muted", wrap=True))

        form_card = Card("The email")
        form = QFormLayout()
        self.sender = QLineEdit()
        self.sender.setPlaceholderText('e.g.  "IT Service Desk" <it-support@example.com>')
        self.subject = QLineEdit()
        self.body = QPlainTextEdit()
        self.body.setPlaceholderText(
            "Paste the message text here, including any web addresses it contains.\n"
            "Tip: in your mail program, hover over (or long-press) each link and copy the real "
            "address it shows.")
        self.body.setMinimumHeight(170)
        self.attachments = QLineEdit()
        self.attachments.setPlaceholderText("File names, separated by commas (optional)")
        form.addRow("From", self.sender)
        form.addRow("Subject", self.subject)
        form.addRow("Message", self.body)
        form.addRow("Attachments", self.attachments)
        form_card.body.addLayout(form)

        buttons = QHBoxLayout()
        self.check_button = QPushButton("Check this email")
        self.check_button.setObjectName("Primary")
        self.check_button.clicked.connect(self.run_check)
        self.clear_button = QPushButton("Clear")
        self.clear_button.clicked.connect(self.clear)
        self.examples = QComboBox()
        self.examples.addItem("Load an example...")
        self.examples.addItems(list(checker.EXAMPLES))
        self.examples.activated.connect(self._load_example)
        buttons.addWidget(self.check_button)
        buttons.addWidget(self.clear_button)
        buttons.addStretch()
        buttons.addWidget(self.examples)
        form_card.body.addLayout(buttons)
        col.addWidget(form_card)

        self.result_card = Card("Result")
        self.verdict_row = QHBoxLayout()
        self.result_card.body.addLayout(self.verdict_row)
        self.findings = label("", wrap=True)
        self.findings.setTextFormat(Qt.TextFormat.RichText)
        self.result_card.body.addWidget(self.findings)
        self.result_card.setVisible(False)
        col.addWidget(self.result_card)
        col.addStretch()

    def refresh(self) -> None:
        """Nothing to load; the page keeps what was typed while the app is open."""

    def clear(self) -> None:
        for field in (self.sender, self.subject, self.attachments):
            field.clear()
        self.body.clear()
        self.result_card.setVisible(False)
        self.report = None

    def _load_example(self, index: int) -> None:
        if index <= 0:
            return
        example = checker.EXAMPLES[self.examples.itemText(index)]
        self.sender.setText(example["sender"])
        self.subject.setText(example["subject"])
        self.body.setPlainText(example["body"])
        self.attachments.setText(example["attachments"])
        self.examples.setCurrentIndex(0)
        self.run_check()

    def run_check(self) -> checker.CheckReport | None:
        if not any(w.strip() for w in (self.sender.text(), self.subject.text(),
                                        self.body.toPlainText())):
            self.result_card.setVisible(True)
            self._set_verdict(None)
            self.findings.setText("Paste at least the sender or the message text first.")
            return None
        report = checker.check(sender=self.sender.text(), subject=self.subject.text(),
                               body=self.body.toPlainText(), attachments=self.attachments.text())
        self.report = report
        self._set_verdict(report)
        parts = []
        if report.findings:
            shown: set[str] = set()
            items = ""
            for f in report.findings:
                hint = ""
                if f.kind not in shown:       # one habit per kind of red flag
                    shown.add(f.kind)
                    hint = (f"<br><span style='color:{theme.SLATE}'>Habit: {html.escape(f.habit)}"
                            f" Related lesson: {html.escape(f.topic_label)}.</span>")
                items += (f"<li style='margin-bottom:6px'><b>{html.escape(f.title)}</b> - "
                          f"{html.escape(f.detail)}{hint}</li>")
            parts.append(f"<b>Warning signs found ({len(report.findings)}):</b><ul>{items}</ul>")
        else:
            parts.append("No common warning signs were found in what you pasted.")
        parts.append("<b>What to do:</b><ul>"
                     + "".join(f"<li>{html.escape(a)}</li>" for a in report.advice) + "</ul>")
        if report.links:
            parts.append(f"<span style='color:{theme.SLATE}'>Web addresses checked (not "
                         "opened): " + ", ".join(f"<code>{html.escape(u)}</code>"
                                                 for u in report.links) + "</span>")
        self.findings.setText(theme.rich("".join(parts)))
        self.result_card.setVisible(True)
        return report

    def _set_verdict(self, report: checker.CheckReport | None) -> None:
        while self.verdict_row.count():
            item = self.verdict_row.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        if report is None:
            return
        self.verdict_row.addWidget(badge(report.verdict, VERDICT_COLOURS[report.verdict]))
        self.verdict_row.addWidget(label(f"warning score {report.score}", "Muted"))
        self.verdict_row.addStretch()
