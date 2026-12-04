"""Progress over time and the behaviour features in plain language."""

from __future__ import annotations

from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QGridLayout,
    QHeaderView,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from phishsense import config
from phishsense.services import facade
from phishsense.services.features import FEATURE_LABELS as FEATURE_TEXT
from phishsense.services.features import FEATURE_NAMES
from phishsense.ui import theme
from phishsense.ui.charts import Chart
from phishsense.ui.context import AppContext
from phishsense.ui.widgets import Card, label, pct


class ProgressView(QWidget):
    """Charts and measurement table for one trainee (used by the trainee's
    Progress page and by the admin's user drill-down)."""

    def __init__(self, title: str = "Progress"):
        super().__init__()
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)
        content = QWidget()
        scroll.setWidget(content)
        col = QVBoxLayout(content)
        col.setContentsMargins(24, 20, 24, 20)
        self.title = label(title, "PageTitle")
        col.addWidget(self.title)
        self.summary = label("", "Muted", wrap=True)
        col.addWidget(self.summary)

        grid = QGridLayout()
        grid.setSpacing(14)
        self.risk_chart, self.rate_chart = Chart(), Chart()
        self.vser_chart, self.level_chart = Chart(), Chart()
        for i, chart in enumerate([self.risk_chart, self.rate_chart,
                                   self.vser_chart, self.level_chart]):
            card = Card()
            card.body.addWidget(chart)
            grid.addWidget(card, i // 2, i % 2)
        col.addLayout(grid)

        effect_card = Card("Is the training working?")
        self.effect_summary = label("", wrap=True)
        effect_card.body.addWidget(self.effect_summary)
        self.session_chart = Chart(7, 2.6)
        effect_card.body.addWidget(self.session_chart)
        effect_card.body.addWidget(label(
            "Each training compared with the sessions before it was assigned and the sessions "
            "after you passed its quiz:", "Muted", wrap=True))
        self.effect_table = QTableWidget(0, 5)
        self.effect_table.setHorizontalHeaderLabels(
            ["Training", "Measured by", "Before", "After", "Change"])
        self.effect_table.verticalHeader().setVisible(False)
        self.effect_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch)
        self.effect_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.effect_table.setMinimumHeight(150)
        effect_card.body.addWidget(self.effect_table)
        self.effect_empty = label(
            "No training completed yet. When you pass a training quiz, this table shows how "
            "you did on that topic before the training and after it.", "Muted", wrap=True)
        effect_card.body.addWidget(self.effect_empty)
        effect_card.body.addWidget(label(
            "Later sessions are usually harder, because difficulty adapts to you. Numbers "
            "come from your own simulations; there is no comparison group.", "Disclaimer",
            wrap=True))
        col.insertWidget(2, effect_card)     # first: the measured answer, then the predictions

        table_card = Card("Your behaviour measurements (latest)")
        self.table = QTableWidget(len(FEATURE_NAMES), 3)
        self.table.setHorizontalHeaderLabels(["Measure", "Value", "Meaning"])
        self.table.verticalHeader().setVisible(False)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 200)
        self.table.setMinimumHeight(390)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        table_card.body.addWidget(self.table)
        col.addWidget(table_card)

    def show_data(self, data: facade.ProgressData) -> None:
        points = data.points
        numbers = [p.number for p in points]
        if points:
            last = points[-1]
            self.summary.setText(
                f"{len(points)} completed simulation(s). Measurements use your last "
                f"{config.FEATURE_WINDOW_SESSIONS} sessions, so older mistakes stop counting "
                "once three newer sessions have replaced them."
                + (f" Current profile: {last.profile}." if last.profile else ""))
        else:
            self.summary.setText("Complete a simulation to see your progress.")

        self.risk_chart.risk_history(numbers, [p.probability for p in points])
        self.rate_chart.rate_history(numbers, {
            "Click rate": [p.features["click_rate"] for p in points],
            "Report accuracy": [p.features["report_accuracy"] for p in points],
        })
        if points:
            latest = points[-1].features
            self.vser_chart.bars("Error rate by attack type (latest)",
                                 [config.VECTOR_LABELS[v] for v in config.VECTORS],
                                 [latest[f"vser_{v}"] for v in config.VECTORS],
                                 colour="#dc2626")
        else:
            self.vser_chart.bars("Error rate by attack type (latest)", [], [])
        self.level_chart.bars("Current difficulty level",
                              [config.VECTOR_LABELS[v] for v in config.VECTORS],
                              [data.levels[v] for v in config.VECTORS],
                              maximum=config.MAX_LEVEL + 0.4, percent=False)

        self._show_effectiveness(data.effectiveness)

        for row, name in enumerate(FEATURE_NAMES):
            title, meaning = FEATURE_TEXT[name]
            if points:
                value = points[-1].features[name]
                shown = f"{value:.1f} s" if name == "mean_decision_latency_s" else f"{value:.0%}"
            else:
                shown = "-"
            for column, text in enumerate([title, shown, meaning]):
                self.table.setItem(row, column, QTableWidgetItem(text))


    def _show_effectiveness(self, eff) -> None:
        if eff is None:
            self.effect_summary.setText("")
            self.session_chart.rate_history([], {}, title=SESSION_CHART_TITLE)
            self.effect_table.setRowCount(0)
            self.effect_table.setVisible(False)
            self.effect_empty.setVisible(True)
            return
        self.effect_table.setVisible(bool(eff.topics))
        self.effect_empty.setVisible(not eff.topics)
        self.effect_summary.setText(eff.summary())
        numbers = [s.number for s in eff.sessions]
        self.session_chart.rate_history(numbers, {
            "Mistakes": [s.mistake_rate for s in eff.sessions],
            "Reported": [s.report_rate for s in eff.sessions],
        }, title=SESSION_CHART_TITLE)
        self.effect_table.setRowCount(len(eff.topics))
        for row, t in enumerate(eff.topics):
            if t.measured:
                change = t.improvement
                verdict = ("better" if change > 0 else "worse" if change < 0 else "no change")
                change_text = f"{abs(change):.0%} {verdict}" if change else verdict
            else:
                change_text = "after your next session"
            cells = [f"{t.title} (level {t.level})", t.measure.label, pct(t.before),
                     pct(t.after), change_text]
            for column, text in enumerate(cells):
                item = QTableWidgetItem(text)
                if column == 4 and t.measured and t.improvement:
                    item.setForeground(QColor(theme.GOOD if t.improvement > 0 else theme.BAD))
                self.effect_table.setItem(row, column, item)
        self.effect_table.resizeColumnsToContents()
        self.effect_table.horizontalHeader().setSectionResizeMode(
            0, QHeaderView.ResizeMode.Stretch)


SESSION_CHART_TITLE = "Each session on its own: mistakes and reports"


class ProgressPage(ProgressView):
    """The signed-in trainee's own progress."""

    def __init__(self, ctx: AppContext):
        super().__init__("Progress")
        self.ctx = ctx

    def refresh(self) -> None:
        data = self.ctx.try_call(self, facade.progress, self.ctx.user_id)
        if data is not None:
            self.show_data(data)
