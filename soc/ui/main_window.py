"""The main window: load a log, browse incidents, read the evidence, ask questions.

Layout::

    [toolbar: Load log | Open database | Log year | Model | hint]
    +-------------------+------------------------------------------+
    | incident table    | detail pane (metadata, rules, summary,   |
    | (worst first;     |   evidence lines)        [Summarize]     |
    |  noise collapsed) +------------------------------------------+
    |                   | Ask the logs: [question........] [Ask]   |
    |                   | answer with clickable citations          |
    +-------------------+------------------------------------------+
    [status bar ............................ progress bar]

Slow work runs in a background thread (soc.ui.workers.Task). The window keeps
its own SQLite connection for reading; each thread opens its own.
"""

from __future__ import annotations

import os
from html import escape
from pathlib import Path
from typing import Callable

from PyQt5.QtCore import QUrl, Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QComboBox, QFileDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMainWindow, QMessageBox,
    QProgressBar,
    QPushButton, QSpinBox, QSplitter, QTextBrowser, QToolBar, QTreeWidget, QTreeWidgetItem,
    QVBoxLayout, QWidget,
)

from soc.ui import data, render
from soc.ui.style import severity_icon
from soc.ui.workers import Task

BACKENDS = [("fake", "Fake (offline, free)"), ("anthropic", "Claude (Anthropic API)")]
CLAUDE_HINT = "Claude needs ANTHROPIC_API_KEY in .env"
COLUMNS = ["Severity", "Title", "Source IP / user", "Start (UTC)", "Rules"]
ROLE_INCIDENT = Qt.UserRole


def default_client(backend: str):
    """Build the model client for a backend name. Only 'anthropic' costs money."""
    from soc.llm.client import FakeLLM, make_client

    return FakeLLM() if backend == "fake" else make_client("anthropic")


class MainWindow(QMainWindow):
    # Emitted when background work finishes (handy for tests and scripts).
    loaded = pyqtSignal()
    summarized = pyqtSignal()
    answered = pyqtSignal()
    failed = pyqtSignal(str)

    def __init__(self, data_dir: str | Path = "data/ui", embedder: str | None = None, year: int | None = None,
                 client_factory: Callable = default_client, run_inline: bool = False,
                 show_dialogs: bool | None = None):
        super().__init__()
        self.data_dir = Path(data_dir)
        self.embedder_name = embedder or data.default_embedder()
        self.client_factory = client_factory
        self.run_inline = run_inline  # run jobs in this thread (for screenshots); the app uses threads
        self.show_dialogs = (not run_inline) if show_dialogs is None else show_dialogs  # error pop-ups
        self.conn = None
        self.db_path: Path | None = None
        self.incidents: list = []
        self.current_incident = None
        self.highlighted_event: int | None = None
        self.last_answer = None
        self._embedders: dict = {}
        self._holds_cache: dict = {}
        self._tasks: set[Task] = set()
        self._busy: set[str] = set()  # running jobs: "load", "summarize", "ask"
        self._closing = False

        self.setWindowTitle("SOC Assistant")
        self.resize(1400, 860)
        self._build_toolbar(year)
        self._build_body()
        self._build_status_bar()
        self._refresh_controls()

    # ---------- building the widgets ----------

    def _build_toolbar(self, year: int | None) -> None:
        bar = QToolBar("Main")
        bar.setMovable(False)
        self.addToolBar(bar)
        self.load_action = bar.addAction("Load log file…", self.choose_log_file)
        self.open_action = bar.addAction("Open database…", self.choose_database)
        bar.addSeparator()
        bar.addWidget(QLabel("Log year"))
        self.year_box = QSpinBox()
        self.year_box.setRange(1990, 2100)
        self.year_box.setValue(year or data.default_year())
        self.year_box.setToolTip("Classic syslog lines have no year; this one is used.")
        bar.addWidget(self.year_box)
        bar.addSeparator()
        bar.addWidget(QLabel("Model"))
        self.backend_box = QComboBox()
        for key, label in BACKENDS:
            self.backend_box.addItem(label, key)
        bar.addWidget(self.backend_box)
        self.hint_label = QLabel("")
        self.hint_label.setObjectName("hint")
        bar.addWidget(self.hint_label)
        self.refresh_backends()

    def _build_body(self) -> None:
        self.table = QTreeWidget()
        self.table.setColumnCount(len(COLUMNS))
        self.table.setHeaderLabels(COLUMNS)
        self.table.setAlternatingRowColors(True)
        self.table.setUniformRowHeights(True)
        header = self.table.header()
        header.setStretchLastSection(False)
        for column, mode in enumerate((QHeaderView.ResizeToContents, QHeaderView.Stretch,
                                       QHeaderView.ResizeToContents, QHeaderView.ResizeToContents,
                                       QHeaderView.ResizeToContents)):
            header.setSectionResizeMode(column, mode)
        self.table.headerItem().setToolTip(4, "Rule numbers, see the README (hover a row for the names)")
        self.table.itemSelectionChanged.connect(self._on_selection)

        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(8, 8, 4, 8)
        self.table_title = QLabel("Incidents")
        self.table_title.setProperty("class", "title")
        left_layout.addWidget(self.table_title)
        left_layout.addWidget(self.table)

        # Detail pane.
        self.summarize_button = QPushButton("Summarize")
        self.summarize_button.setToolTip("Ask the selected model to explain this incident, citing its lines.")
        self.summarize_button.clicked.connect(self.summarize_selected)
        self.detail_title = QLabel("Incident detail")
        self.detail_title.setProperty("class", "title")
        top_row = QHBoxLayout()
        top_row.addWidget(self.detail_title)
        top_row.addStretch(1)
        top_row.addWidget(self.summarize_button)
        self.detail = QTextBrowser()
        self.detail.setOpenLinks(False)
        self.detail.anchorClicked.connect(self._on_link)
        detail_box = QWidget()
        detail_layout = QVBoxLayout(detail_box)
        detail_layout.setContentsMargins(4, 8, 8, 4)
        detail_layout.addLayout(top_row)
        detail_layout.addWidget(self.detail)

        # Ask panel.
        self.question = QLineEdit()
        self.question.setPlaceholderText('Ask about the logs, e.g. "What did 5.188.10.180 do?"')
        self.question.returnPressed.connect(self.ask_question)
        self.ask_button = QPushButton("Ask")
        self.ask_button.clicked.connect(self.ask_question)
        ask_title = QLabel("Ask the logs")
        ask_title.setProperty("class", "title")
        ask_row = QHBoxLayout()
        ask_row.addWidget(self.question, 1)
        ask_row.addWidget(self.ask_button)
        self.answer = QTextBrowser()
        self.answer.setOpenLinks(False)
        self.answer.anchorClicked.connect(self._on_link)
        ask_box = QWidget()
        ask_layout = QVBoxLayout(ask_box)
        ask_layout.setContentsMargins(4, 4, 8, 8)
        ask_layout.addWidget(ask_title)
        ask_layout.addLayout(ask_row)
        ask_layout.addWidget(self.answer)

        right = QSplitter(Qt.Vertical)
        right.addWidget(detail_box)
        right.addWidget(ask_box)
        right.setStretchFactor(0, 3)
        right.setStretchFactor(1, 2)

        body = QSplitter(Qt.Horizontal)
        body.setObjectName("central")
        body.addWidget(left)
        body.addWidget(right)
        body.setStretchFactor(0, 5)
        body.setStretchFactor(1, 6)
        body.setSizes([700, 700])
        self.setCentralWidget(body)
        self._show_welcome()

    def _build_status_bar(self) -> None:
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setVisible(False)
        self.statusBar().addPermanentWidget(self.progress)
        self.statusBar().showMessage("Load a .log or .csv file to start.")

    def _show_welcome(self) -> None:
        self.detail.setHtml(
            f"<style>{render.CSS}</style><h2>Welcome</h2>"
            "<p>Load an SSH log (<b>.log</b>) or a <b>.csv</b> export. The app reads it, runs the detection "
            "rules, groups alerts into incidents and builds a search index, all on this computer.</p>"
            "<p class='muted'>Rules find the attacks; the AI only explains them. Every answer cites the exact "
            "log lines it is based on.</p>")
        self.answer.setHtml(f"<style>{render.CSS}</style><p class='muted'>Answers appear here. "
                            "Click a citation to jump to its log line.</p>")

    # ---------- model backend ----------

    def refresh_backends(self) -> None:
        """Enable Claude only when an API key is set; Fake stays the default."""
        has_key = bool(os.getenv("ANTHROPIC_API_KEY"))
        index = self.backend_box.findData("anthropic")
        item = self.backend_box.model().item(index)
        item.setEnabled(has_key)
        item.setToolTip("" if has_key else CLAUDE_HINT)
        if not has_key and self.backend_box.currentData() == "anthropic":
            self.backend_box.setCurrentIndex(self.backend_box.findData("fake"))
        self.hint_label.setText("" if has_key else CLAUDE_HINT)
        self.hint_label.setVisible(not has_key)
        self.backend_box.setToolTip("Fake answers are canned and free. Claude sends the shown log lines to "
                                    "the Anthropic API and costs money: public data only.")

    def backend(self) -> str:
        return self.backend_box.currentData()

    # ---------- running jobs ----------

    def _start(self, name: str, job: Callable, on_ok: Callable, on_fail: Callable | None = None) -> None:
        """Run ``job(progress)`` in a background thread (or right here when run_inline).

        ``name`` ("load", "summarize" or "ask") marks the job as running until it ends,
        so the buttons that would clash with it stay disabled meanwhile.
        """
        self._busy.add(name)
        self._refresh_controls()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setVisible(True)
        fail = on_fail or self._on_failed

        def succeeded(result) -> None:
            self._finish(name)
            on_ok(result)

        def failed(message: str) -> None:
            self._finish(name)
            fail(message)

        if self.run_inline:
            try:
                result = job(self._on_progress)
            except Exception as exc:
                failed(str(exc) or type(exc).__name__)
                return
            succeeded(result)
            return
        task = Task(job, self)
        task.progress.connect(self._on_progress)
        task.succeeded.connect(succeeded)
        task.failed.connect(failed)
        task.finished.connect(lambda: self._tasks.discard(task))
        self._tasks.add(task)
        task.start()

    def _finish(self, name: str) -> None:
        self._busy.discard(name)
        if not self._busy:
            self.progress.setVisible(False)
        self._refresh_controls()

    def _on_progress(self, percent: int, message: str) -> None:
        """Show progress; a negative percent (data.BUSY) means "working, length unknown"."""
        if percent < 0:
            self.progress.setRange(0, 0)  # a moving busy bar
        else:
            self.progress.setRange(0, 100)
            self.progress.setValue(percent)
        self.statusBar().showMessage(message)

    def _done(self, message: str) -> None:
        self.statusBar().showMessage(message)

    def _on_failed(self, message: str) -> None:
        """Show an error in the status bar and in a dialog, and keep the app usable."""
        self._done(f"Error: {message}")
        self._refresh_controls()
        self.failed.emit(message)
        self.show_error(message)

    def show_error(self, message: str) -> None:
        if self.show_dialogs and not self._closing:
            QMessageBox.warning(self, "SOC Assistant", message)

    def closeEvent(self, event) -> None:
        """Close at once when idle; with a job still running, hide now and close when it ends.

        Destroying a QThread that is still running would crash the app (for example
        while a slow model call is waiting for an answer).
        """
        running = [task for task in self._tasks if task.isRunning()]
        if running:
            self._closing = True
            event.ignore()
            self.hide()
            for task in running:
                task.finished.connect(self._close_when_idle)
            return
        if self.conn is not None:
            self.conn.close()
            self.conn = None
        super().closeEvent(event)

    def _close_when_idle(self) -> None:
        # Closing a hidden window still counts as "last window closed", so the app then quits.
        if not any(task.isRunning() for task in self._tasks):
            self.close()

    # ---------- loading ----------

    def choose_log_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Load a log file", "", "Logs (*.log *.csv *.txt);;All files (*)")
        if path:
            self.load_log(path)

    def choose_database(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open a database", "", "SQLite (*.db);;All files (*)")
        if path:
            self.open_db(path)

    def load_log(self, path: str | Path) -> None:
        """Ingest, detect, correlate and index a log file in the background."""
        log_path = Path(path)
        db_path = data.db_path_for_log(log_path, self.data_dir)
        year, embedder = self.year_box.value(), self.embedder_name
        self.statusBar().showMessage(f"Loading {log_path.name} ...")
        self._start("load", lambda progress: data.run_pipeline(log_path, db_path, year, embedder, progress),
                    self._on_pipeline_done)

    def _on_pipeline_done(self, result: data.PipelineResult) -> None:
        if not self.open_db(result.db_path, quiet=True):
            return  # the error is already shown
        # Only the file name: a full path would show the user name (and end up in screenshots).
        self._done(f"Loaded {result.parsed:,} events ({result.added:,} new): {result.alerts} alerts, "
                   f"{result.incidents} incidents. Database: {result.db_path.name}")
        self.loaded.emit()

    def open_db(self, path: str | Path, quiet: bool = False) -> bool:
        """Show the incidents of an existing database. Returns False (and shows the error) if it fails."""
        try:
            conn, incidents = data.open_database(path)
        except Exception as exc:
            self._on_failed(str(exc))
            return False
        if self.conn is not None:
            self.conn.close()
        self.conn, self.incidents, self.db_path = conn, incidents, Path(path)
        self._holds_cache = {}
        self.current_incident = None
        self.highlighted_event = None
        self.setWindowTitle(f"SOC Assistant – {self.db_path.name}")
        self._fill_table()
        self._refresh_controls()
        if not quiet:
            self._done(f"Opened {self.db_path.name} ({len(incidents)} incidents).")
            self.loaded.emit()
        real, _ = data.split_incidents(self.incidents)
        if real:
            self.select_incident(real[0].id)
        else:
            self.detail.setHtml(f"<style>{render.CSS}</style><h2>No incidents</h2>"
                                "<p class='muted'>No detection rule fired on this log. You can still ask "
                                "questions about it below.</p>")
        return True

    def _refresh_controls(self) -> None:
        """Enable only what makes sense now: nothing clashes with a running job."""
        busy = self._busy
        self.load_action.setEnabled(not busy)
        self.open_action.setEnabled(not busy)
        ready = self.conn is not None and "load" not in busy
        self.question.setEnabled(ready)
        self.ask_button.setEnabled(ready and "ask" not in busy)
        inc = self.current_incident
        self.summarize_button.setEnabled(ready and inc is not None and not inc.noise and "summarize" not in busy)
        self.summarize_button.setToolTip(
            "Background noise is not summarized." if inc is not None and inc.noise
            else "Ask the selected model to explain this incident, citing its lines.")

    # ---------- incident table ----------

    def _fill_table(self) -> None:
        self.table.blockSignals(True)
        self.table.clear()
        real, noise = data.split_incidents(self.incidents)
        for incident in real:
            self.table.addTopLevelItem(self._row(incident))
        self.noise_group = None
        if noise:
            group = QTreeWidgetItem([f"Background noise ({len(noise)})"])
            group.setToolTip(0, "Incidents made only of failed root logins. They are low and not summarized.")
            font = group.font(0)
            font.setItalic(True)
            group.setFont(0, font)
            for incident in noise:
                group.addChild(self._row(incident))
            self.table.addTopLevelItem(group)
            group.setFirstColumnSpanned(True)  # only works once the item is in the tree
            group.setExpanded(False)
            self.noise_group = group
        self.table.blockSignals(False)
        self.table_title.setText(f"Incidents ({len(real)}" + (f" + {len(noise)} noise)" if noise else ")"))

    def _row(self, incident) -> QTreeWidgetItem:
        item = QTreeWidgetItem([
            f"{incident.severity.capitalize()} {incident.score}",
            incident.title,
            data.who(incident),
            data.short_time(incident.start_time),
            data.rule_numbers(incident.rules),
        ])
        item.setIcon(0, severity_icon(incident.severity))
        item.setData(0, ROLE_INCIDENT, incident.id)
        item.setToolTip(1, f"<p>{escape(incident.title)}</p>")  # titles hold user names from the log
        item.setToolTip(4, data.rules_text(incident.rules))
        return item

    def _item_for(self, incident_id: int) -> QTreeWidgetItem | None:
        def walk(item):
            if item.data(0, ROLE_INCIDENT) == incident_id:
                return item
            for i in range(item.childCount()):
                found = walk(item.child(i))
                if found:
                    return found
            return None
        return walk(self.table.invisibleRootItem())

    def _on_selection(self) -> None:
        items = self.table.selectedItems()
        if not items:
            return
        incident_id = items[0].data(0, ROLE_INCIDENT)
        if incident_id is not None and (self.current_incident is None or incident_id != self.current_incident.id):
            self._show_incident(self._incident(incident_id), highlight=None)

    def _incident(self, incident_id: int):
        return next((inc for inc in self.incidents if inc.id == incident_id), None)

    def select_incident(self, incident_id: int, highlight: int | None = None) -> None:
        """Select an incident in the table and show it, optionally scrolled to one evidence line."""
        incident = self._incident(incident_id)
        if incident is None:
            return
        item = self._item_for(incident_id)
        if item is not None:
            if item.parent() is not None:
                item.parent().setExpanded(True)
            self.table.blockSignals(True)
            self.table.setCurrentItem(item)
            self.table.blockSignals(False)
            self.table.scrollToItem(item)
        self._show_incident(incident, highlight)

    # ---------- detail pane ----------

    def _show_incident(self, incident, highlight: int | None) -> None:
        if incident is None or self.conn is None:
            return
        self.current_incident = incident
        self.highlighted_event = highlight
        detail = data.incident_detail(self.conn, incident, also_show=highlight)
        self.detail.setHtml(render.incident_html(detail, highlight))
        self.detail_title.setText(f"Incident #{incident.id}")
        if highlight is not None:
            self.detail.scrollToAnchor(f"E{highlight}")
        self._refresh_controls()

    def summarize_selected(self) -> None:
        """Ask the model to explain the selected incident (in the background)."""
        incident = self.current_incident
        if incident is None or self.db_path is None:
            return
        try:
            client = self.client_factory(self.backend())
        except Exception as exc:
            self._on_failed(str(exc))
            return
        db_path, key, name = self.db_path, incident.incident_key, client.name
        self.statusBar().showMessage(f"Summarizing incident #{incident.id} with {name} ...")
        self._start("summarize", lambda progress: data.summarize_job(db_path, key, client, progress),
                    lambda result: self._on_summary(incident.id, result))

    def _on_summary(self, incident_id: int, result) -> None:
        state = "valid" if result.valid else "INVALID (failed the checks twice)"
        self._done(f"Summary for #{incident_id}: {state}, {result.attempts} call(s) to {result.model}.")
        if self.current_incident is not None and self.current_incident.id == incident_id:
            self._show_incident(self.current_incident, self.highlighted_event)
        self._refresh_controls()
        self.summarized.emit()

    # ---------- ask panel ----------

    def ask_question(self) -> None:
        """Search the logs for the question and get a cited answer (in the background)."""
        question = self.question.text().strip()
        if not question or self.db_path is None:
            return
        try:
            client = self.client_factory(self.backend())
        except Exception as exc:
            self._on_failed(str(exc))
            return
        db_path, embedder, embedders = self.db_path, self.embedder_name, self._embedders
        self.answer.setHtml(f"<style>{render.CSS}</style><p class='muted'>Searching …</p>")
        self._start("ask", lambda progress: data.ask_job(db_path, question, client, embedder, embedders, progress),
                    self._on_answer, self._on_ask_failed)

    def _on_answer(self, result) -> None:
        self.last_answer = result
        self.answer.setHtml(render.answer_html(result))
        self._done(f"Answered ({result.status}).")
        self.answered.emit()

    def _on_ask_failed(self, message: str) -> None:
        self.answer.setHtml(f"<style>{render.CSS}</style><p class='note'>{escape(message)}</p>")
        self._on_failed(message)

    # ---------- citations ----------

    def _on_link(self, url: QUrl) -> None:
        scheme, value = url.scheme(), url.path() or url.toString().partition(":")[2]
        if not value.isdigit():
            return
        if scheme == "cite":
            self.jump_to_event(int(value))
        elif scheme == "incident":
            self.select_incident(int(value))

    def jump_to_event(self, event_id: int) -> None:
        """Show a log line: inside its incident's evidence if it has one, else with its neighbours."""
        if self.conn is None:
            return
        prefer = self.current_incident.id if self.current_incident is not None else None
        incident = data.find_incident_for_event(self.incidents, event_id, prefer, self._holds_cache)
        if incident is not None:
            self.select_incident(incident.id, highlight=event_id)
            line = data.load_lines(self.conn, [event_id])
            where = line[0].location if line else f"E{event_id}"
            self.statusBar().showMessage(f"{where} (incident #{incident.id})")
            return
        self.current_incident = None
        self.highlighted_event = event_id
        self.table.clearSelection()
        self.detail_title.setText("Log line")
        lines = data.context_lines(self.conn, event_id)
        self.detail.setHtml(render.context_html(event_id, lines))
        self.detail.scrollToAnchor(f"E{event_id}")
        target = next((line for line in lines if line.event_id == event_id), None)
        where = f"{target.source_file}:{target.line_no}" if target else f"E{event_id}"
        self.statusBar().showMessage(f"{where} (not part of any incident)")
        self._refresh_controls()

