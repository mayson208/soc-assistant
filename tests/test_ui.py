"""Desktop app tests (step 6). pytest-qt, offscreen Qt, FakeLLM and HashEmbedder only:
no window on screen, no network, no model download, no real API call."""

from __future__ import annotations

import os
import sqlite3
import sys

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")  # before Qt is imported

import pytest

pytest.importorskip("PyQt5")
pytest.importorskip("pytestqt")

import threading  # noqa: E402

from PyQt5.QtCore import QUrl  # noqa: E402

from soc.correlate import load_incidents  # noqa: E402
from soc.llm.client import FakeLLM  # noqa: E402
from soc.ui import data, main_window, render  # noqa: E402
from soc.ui.__main__ import main as ui_main  # noqa: E402
from soc.ui.main_window import CLAUDE_HINT, MainWindow  # noqa: E402
from tests.conftest import FIXTURES  # noqa: E402

TIMEOUT = 60_000  # ms; the pipeline on a tiny log takes well under a second
ATTACKER = "203.0.113.50"   # attack_scenario.log: failed root logins, then a root login succeeds
NOISE_IP = "198.51.100.99"  # only failed root logins over 2 sshd PIDs -> background noise

# Appended to attack_scenario.log: one IP failing root 6 times over two connections.
NOISE_LINES = "".join(
    f"Dec 10 13:00:{second:02d} bastion sshd[{800 + second // 30}]: Failed password for root from "
    f"{NOISE_IP} port {42000 + second} ssh2\n"
    for second in range(0, 60, 10)
)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    """Safety net: no real Anthropic client and no sentence-transformers model in these tests."""
    import anthropic

    def refuse(*args, **kwargs):
        raise AssertionError("Tests must not create a real Anthropic client")

    monkeypatch.setattr(anthropic, "Anthropic", refuse)
    monkeypatch.setitem(sys.modules, "sentence_transformers", None)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)


@pytest.fixture(autouse=True)
def dialogs(monkeypatch):
    """Error dialogs are recorded instead of shown (a real one would block the test)."""
    shown: list[str] = []
    monkeypatch.setattr(main_window.QMessageBox, "warning",
                        lambda parent, title, text, *args: shown.append(text))
    return shown


@pytest.fixture
def log_file(tmp_path):
    """attack_scenario.log plus a background-noise IP."""
    path = tmp_path / "scenario.log"
    text = (FIXTURES / "attack_scenario.log").read_text(encoding="utf-8")
    path.write_text(text + NOISE_LINES, encoding="utf-8", newline="\n")
    return path


class Recorder:
    """A client factory that records which backend was asked for and always returns a FakeLLM."""

    def __init__(self, responses=None):
        self.backends: list[str] = []
        self.clients: list[FakeLLM] = []
        self.responses = responses

    def __call__(self, backend: str) -> FakeLLM:
        self.backends.append(backend)
        self.clients.append(FakeLLM(self.responses))
        return self.clients[-1]


@pytest.fixture
def factory():
    return Recorder()


@pytest.fixture
def window(qtbot, tmp_path, factory):
    win = MainWindow(data_dir=tmp_path / "ui", embedder="hash", year=2024, client_factory=factory)
    qtbot.addWidget(win)
    return win


@pytest.fixture
def loaded(qtbot, window, log_file):
    """The window after loading the scenario log in a background thread."""
    with qtbot.waitSignal(window.loaded, timeout=TIMEOUT):
        window.load_log(log_file)
    return window


def top_items(win):
    return [win.table.topLevelItem(i) for i in range(win.table.topLevelItemCount())]


# ---------- loading ----------

def test_load_runs_the_pipeline_in_a_thread_and_fills_the_table(qtbot, window, log_file, tmp_path):
    with qtbot.waitSignal(window.loaded, timeout=TIMEOUT):
        window.load_log(log_file)
        assert window._tasks, "the pipeline should run in a background thread"
        assert not window.load_action.isEnabled()
    assert window.load_action.isEnabled()
    assert not window.progress.isVisible()
    assert "incidents" in window.statusBar().currentMessage()
    assert window.db_path == data.db_path_for_log(log_file, tmp_path / "ui")
    assert window.db_path.name.startswith("scenario-")
    assert str(tmp_path) not in window.statusBar().currentMessage()  # file name only, no local path

    items = top_items(window)
    assert [item.text(0) for item in items[:2]] == ["Critical 10", "Medium 5"]
    assert ATTACKER in items[0].text(2)
    assert items[0].text(3) == "2024-12-10 10:00:00"
    assert items[0].text(4).startswith("3, ")
    assert items[-1].text(0) == "Background noise (1)"
    # The worst incident is selected and shown right away.
    assert window.current_incident.severity == "critical"
    assert window.summarize_button.isEnabled() and window.ask_button.isEnabled()


def test_loading_the_same_file_again_adds_nothing(qtbot, loaded, log_file):
    with qtbot.waitSignal(loaded.loaded, timeout=TIMEOUT):
        loaded.load_log(log_file)
    assert "(0 new)" in loaded.statusBar().currentMessage()
    assert len(loaded.incidents) == 3


def test_csv_file_loads(qtbot, window):
    with qtbot.waitSignal(window.loaded, timeout=TIMEOUT):
        window.load_log(FIXTURES / "events.csv")
    assert window.incidents == []
    assert "No incidents" in window.detail.toPlainText()
    assert window.ask_button.isEnabled()  # questions still work without incidents


def test_missing_file_reports_an_error_and_keeps_the_app_usable(qtbot, window, tmp_path, dialogs):
    with qtbot.waitSignal(window.failed, timeout=TIMEOUT) as blocker:
        window.load_log(tmp_path / "nope.log")
    assert "No such file" in blocker.args[0]
    assert dialogs == [blocker.args[0]]  # shown in a dialog, not only in the status bar
    assert window.statusBar().currentMessage().startswith("Error:")
    assert window.load_action.isEnabled() and window.open_action.isEnabled()


def test_open_an_existing_database(qtbot, loaded, tmp_path, factory):
    other = MainWindow(data_dir=tmp_path / "x", embedder="hash", client_factory=factory)
    qtbot.addWidget(other)
    with qtbot.waitSignal(other.loaded, timeout=TIMEOUT):
        other.open_db(loaded.db_path)
    assert len(other.incidents) == 3
    assert other.current_incident.severity == "critical"


def test_open_database_that_does_not_exist(qtbot, window, tmp_path):
    with qtbot.waitSignal(window.failed, timeout=TIMEOUT):
        window.open_db(tmp_path / "missing.db")
    assert window.conn is None


# ---------- incident table ----------

def test_noise_is_collapsed_under_background_noise(loaded):
    group = top_items(loaded)[-1]
    assert group.text(0) == "Background noise (1)"
    assert not group.isExpanded()
    assert group.childCount() == 1
    assert NOISE_IP in group.child(0).text(2)
    assert group.child(0).text(4) == "5b"


def test_rows_are_sorted_worst_first():
    def inc(i, score, severity, start, noise=False):
        return data.Incident(title=f"#{i}", group_key=f"ip:{i}", severity=severity, score=score,
                             start_time=start, end_time=start, noise=noise, id=i)

    real, noise = data.split_incidents([inc(1, 4, "medium", "b"), inc(2, 10, "critical", "c"),
                                        inc(3, 4, "medium", "a"), inc(4, 2, "low", "a", noise=True)])
    assert [i.id for i in real] == [2, 3, 1]
    assert [i.id for i in noise] == [4]


def test_who_column_for_ip_and_user_incidents():
    by_ip = data.Incident("t", "ip:1.2.3.4", "low", 2, "a", "a", src_ips=["1.2.3.4"], users=["root"])
    by_user = data.Incident("t", "user:root", "medium", 4, "a", "a", src_ips=["1.1.1.1", "2.2.2.2"])
    assert data.who(by_ip) == "1.2.3.4 · root"
    assert data.who(by_user) == "user root · 2 IPs"


# ---------- detail pane ----------

def test_detail_shows_metadata_rule_rollup_and_cited_evidence_lines(loaded):
    html = loaded.detail.toPlainText()
    inc = loaded.current_incident
    assert inc.title in html
    assert "Rules that fired" in html and "root_login_success" in html and "success_after_failures" in html
    assert "a successful login is in the evidence" in html
    for line in data.load_lines(loaded.conn, inc.event_ids):
        assert f"scenario.log:{line.line_no}" in html
    assert "No summary yet" in html


def test_selecting_a_row_shows_that_incident(qtbot, loaded):
    loaded.table.setCurrentItem(top_items(loaded)[1])
    assert loaded.current_incident.severity == "medium"
    assert "198.51.100.20" in loaded.detail.toPlainText()


def test_evidence_is_capped_but_cited_lines_are_always_shown(loaded):
    inc = loaded.current_incident
    last = inc.event_ids[-1]
    detail = data.incident_detail(loaded.conn, inc, also_show=last, limit=2)
    assert detail.total_lines == len(inc.event_ids)
    assert [line.event_id for line in detail.lines] == sorted(inc.event_ids[:2] + [last])
    html = render.incident_html(detail)
    assert f"3 of {len(inc.event_ids)} lines shown" in html


def test_rule_rollup_counts_alerts_and_lines(loaded):
    rollup = {r.rule: r for r in data.rule_rollup(loaded.conn, loaded.current_incident)}
    assert rollup["root_login_success"].severity == "critical"
    assert all(r.alerts >= 1 and r.lines >= 1 for r in rollup.values())


# ---------- summaries ----------

def test_summarize_uses_the_fake_backend_by_default_and_shows_the_summary(qtbot, loaded, factory):
    assert loaded.backend() == "fake"
    with qtbot.waitSignal(loaded.summarized, timeout=TIMEOUT):
        loaded.summarize_selected()
    assert factory.backends == ["fake"]
    assert factory.clients[0].calls == 1
    html = loaded.detail.toHtml()
    assert "AI summary" in html and "Fake summary" in html
    assert "cite:" in html  # citations are links
    row = sqlite3.connect(loaded.db_path).execute("SELECT status, model FROM summaries").fetchone()
    assert tuple(row) == ("valid", "fake")


def test_an_answer_that_fails_the_checks_twice_is_not_shown(qtbot, loaded):
    loaded.client_factory = Recorder(responses=["not json", "still not json"])
    with qtbot.waitSignal(loaded.summarized, timeout=TIMEOUT):
        loaded.summarize_selected()
    html = loaded.detail.toPlainText()
    assert "failed the citation checks twice" in html
    assert "Fake summary" not in html


def test_noise_incidents_cannot_be_summarized(loaded):
    noise = next(inc for inc in loaded.incidents if inc.noise)
    loaded.select_incident(noise.id)
    assert top_items(loaded)[-1].isExpanded()  # selecting a child opens the group
    assert not loaded.summarize_button.isEnabled()
    assert "not summarized" in loaded.detail.toPlainText()


# ---------- model picker ----------

def test_claude_is_disabled_with_a_hint_without_an_api_key(window):
    index = window.backend_box.findData("anthropic")
    assert not window.backend_box.model().item(index).isEnabled()
    assert window.hint_label.text() == CLAUDE_HINT
    assert window.backend() == "fake"


def test_claude_is_enabled_with_an_api_key(qtbot, loaded, monkeypatch, factory):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    loaded.refresh_backends()
    index = loaded.backend_box.findData("anthropic")
    assert loaded.backend_box.model().item(index).isEnabled()
    assert loaded.hint_label.text() == ""
    loaded.backend_box.setCurrentIndex(index)
    with qtbot.waitSignal(loaded.summarized, timeout=TIMEOUT):
        loaded.summarize_selected()
    assert factory.backends == ["anthropic"]  # the test factory hands back a FakeLLM: no API call

    monkeypatch.delenv("ANTHROPIC_API_KEY")
    loaded.refresh_backends()
    assert loaded.backend() == "fake"  # the picker falls back when the key goes away


# ---------- ask panel and citations ----------

def ask(qtbot, win, question: str):
    win.question.setText(question)
    with qtbot.waitSignal(win.answered, timeout=TIMEOUT):
        win.ask_question()
    return win.last_answer


def test_ask_answers_with_clickable_citations_that_jump_to_the_line(qtbot, loaded, factory):
    result = ask(qtbot, loaded, f"What did {ATTACKER} do?")
    assert result.valid and factory.backends == ["fake"]
    cited = result.answer.claims[0]["event_ids"][0]
    html = loaded.answer.toHtml()
    assert f"cite:{cited}" in html and "scenario.log:" in loaded.answer.toPlainText()

    loaded.select_incident(next(i.id for i in loaded.incidents if i.severity == "medium"))
    loaded._on_link(QUrl(f"cite:{cited}"))  # what clicking the citation does
    assert loaded.highlighted_event == cited
    assert cited in loaded.current_incident.event_ids
    assert ATTACKER in loaded.current_incident.src_ips
    assert render.HIGHLIGHT in loaded.detail.toHtml()
    assert "scenario.log:" in loaded.statusBar().currentMessage()


def test_citation_to_a_line_in_no_incident_shows_its_neighbours(loaded):
    line_id = loaded.conn.execute("SELECT id FROM events WHERE raw LIKE '%Accepted publickey for alice%'"
                                  ).fetchone()[0]
    loaded._on_link(QUrl(f"cite:{line_id}"))
    assert loaded.current_incident is None
    assert loaded.detail_title.text() == "Log line"
    html = loaded.detail.toPlainText()
    assert "not part of any incident" in html and "Accepted publickey for alice" in html
    assert not loaded.summarize_button.isEnabled()


def test_incident_links_in_answers_select_the_incident(loaded):
    medium = next(i for i in loaded.incidents if i.severity == "medium")
    loaded._on_link(QUrl(f"incident:{medium.id}"))
    assert loaded.current_incident.id == medium.id


def test_ask_with_no_matching_lines_calls_no_model(qtbot, loaded, factory):
    result = ask(qtbot, loaded, "What did 192.0.2.250 do?")
    assert result.status == "no_data"
    assert factory.clients[-1].calls == 0
    assert "No log lines match" in loaded.answer.toPlainText()


def test_ask_builds_a_missing_index_first(qtbot, loaded):
    loaded.conn.execute("DELETE FROM rag_meta")
    loaded.conn.commit()
    assert ask(qtbot, loaded, f"What did {ATTACKER} do?").valid


def test_empty_question_does_nothing(loaded, factory):
    loaded.question.setText("   ")
    loaded.ask_question()
    assert factory.backends == []


# ---------- safety of the rendered HTML ----------

def test_log_text_and_model_text_are_escaped():
    evil = data.LogLine(7, "x.log", 3, None, "other", '<a href="cite:1">click</a><script>alert(1)</script>')
    html = render.line_rows([evil])
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert 'href="cite:1"' not in html  # only links built from numbers exist
    assert render.link_tags("see [E12] <b>x</b>") == 'see <a href="cite:12">[E12]</a> &lt;b&gt;x&lt;/b&gt;'


def test_summary_html_tolerates_missing_fields():
    assert "No summary yet" in render.summary_html(None, {})
    assert "Short" in render.summary_html({"status": "valid", "model": "fake", "answer": {"title": "Short"}}, {})
    invalid = render.summary_html({"status": "invalid", "model": "fake", "errors": ["bad <json>"]}, {})
    assert "bad &lt;json&gt;" in invalid


def test_find_incident_for_event_prefers_the_current_incident():
    a = data.Incident("a", "ip:a", "low", 2, "x", "x", evidence=[data_evidence(1), data_evidence(2)], id=1)
    b = data.Incident("b", "ip:b", "high", 8, "x", "x", evidence=[data_evidence(2)], id=2)
    assert data.find_incident_for_event([a, b], 2).id == 2           # worst first
    assert data.find_incident_for_event([a, b], 2, prefer=1).id == 1  # unless the shown one has it
    assert data.find_incident_for_event([a, b], 99) is None


def data_evidence(event_id: int):
    from soc.detect.alerts import Evidence

    return Evidence(event_id, "x.log", event_id)


# ---------- entry point ----------

def test_entry_point_help(capsys, monkeypatch):
    monkeypatch.setattr("soc.ui.__main__.load_dotenv", lambda: None)  # keep a real .env out of the tests
    with pytest.raises(SystemExit) as exit_info:
        ui_main(["--help"])
    assert exit_info.value.code == 0
    assert "--data-dir" in capsys.readouterr().out


def test_incidents_in_db_match_table(loaded):
    real, noise = data.split_incidents(load_incidents(loaded.conn))
    assert loaded.table_title.text() == f"Incidents ({len(real)} + {len(noise)} noise)"


# ---------- review fixes ----------

def test_errors_from_summarize_show_a_dialog_and_keep_the_status_text(loaded, dialogs):
    def broken(backend):
        raise ValueError("no client for you")

    loaded.client_factory = broken
    loaded.summarize_selected()
    assert dialogs == ["no client for you"]
    assert loaded.statusBar().currentMessage() == "Error: no client for you"


def test_no_dialogs_when_turned_off(qtbot, tmp_path, dialogs, factory):
    quiet = MainWindow(data_dir=tmp_path, embedder="hash", client_factory=factory, show_dialogs=False)
    qtbot.addWidget(quiet)
    with qtbot.waitSignal(quiet.failed, timeout=TIMEOUT):
        quiet.open_db(tmp_path / "missing.db")
    assert dialogs == []


def test_a_failed_open_after_loading_does_not_report_success(qtbot, window, log_file, monkeypatch, dialogs):
    def broken(path):
        raise RuntimeError("database is damaged")

    monkeypatch.setattr(data, "open_database", broken)
    with qtbot.assertNotEmitted(window.loaded):
        with qtbot.waitSignal(window.failed, timeout=TIMEOUT):
            window.load_log(log_file)
    assert window.statusBar().currentMessage() == "Error: database is damaged"
    assert dialogs == ["database is damaged"]


def test_summarize_and_ask_are_disabled_while_a_log_loads(qtbot, loaded, log_file):
    assert loaded.summarize_button.isEnabled()
    with qtbot.waitSignal(loaded.loaded, timeout=TIMEOUT):
        loaded.load_log(log_file)
        assert not loaded.summarize_button.isEnabled()
        assert not loaded.ask_button.isEnabled()
        assert not loaded.open_action.isEnabled()
    assert loaded.summarize_button.isEnabled() and loaded.ask_button.isEnabled()
    assert not loaded.progress.isVisible()


def test_unknown_length_steps_show_a_busy_bar(loaded, log_file, tmp_path):
    steps = []
    data.run_pipeline(log_file, tmp_path / "again.db", 2024, "hash", lambda p, m: steps.append(p))
    assert data.BUSY in steps and steps[-1] == 100
    loaded._on_progress(data.BUSY, "Building ...")
    assert loaded.progress.maximum() == 0
    loaded._on_progress(50, "Half")
    assert (loaded.progress.maximum(), loaded.progress.value()) == (100, 50)


def test_logs_with_the_same_name_get_different_databases(tmp_path):
    a, b = tmp_path / "a" / "auth.log", tmp_path / "b" / "auth.log"
    paths = {data.db_path_for_log(p, tmp_path) for p in (a, b, tmp_path / "auth.csv")}
    assert len(paths) == 3
    assert data.db_path_for_log(a, tmp_path) == data.db_path_for_log(a, tmp_path)  # stable


def test_title_tooltips_are_escaped(qtbot, tmp_path, factory):
    win = MainWindow(data_dir=tmp_path, embedder="hash", client_factory=factory)
    qtbot.addWidget(win)
    evil = data.Incident("Attack on <h1>x</h1>", "user:<h1>x</h1>", "medium", 4, "a", "a", id=1)
    tip = win._row(evil).toolTip(1)
    assert "<h1>" not in tip and "&lt;h1&gt;" in tip


def test_citation_jump_scrolls_the_line_into_view(qtbot, loaded):
    loaded.resize(1400, 600)
    loaded.show()
    qtbot.waitExposed(loaded)
    critical = next(i for i in loaded.incidents if i.severity == "critical")
    last = critical.event_ids[-1]
    loaded.select_incident(next(i.id for i in loaded.incidents if i.severity == "medium"))
    assert loaded.detail.verticalScrollBar().value() == 0
    loaded._on_link(QUrl(f"cite:{last}"))
    assert loaded.current_incident.id == critical.id
    assert loaded.detail.verticalScrollBar().value() > 0


def test_closing_during_a_job_waits_for_it_instead_of_crashing(qtbot, loaded):
    release = threading.Event()
    loaded._start("ask", lambda progress: release.wait(10), lambda result: None)
    task = next(iter(loaded._tasks))
    loaded.close()
    assert loaded.conn is not None and loaded._closing  # hidden, not torn down
    release.set()
    qtbot.waitUntil(lambda: not task.isRunning() and loaded.conn is None, timeout=TIMEOUT)


def test_rule_rollup_cells_do_not_wrap(loaded):
    html = render.rollup_table(data.rule_rollup(loaded.conn, loaded.current_incident))
    assert html.count("class='nw'") >= 8 and "white-space:nowrap" in render.badge("medium")
    assert "white-space: nowrap" in render.CSS.split("th {")[1].split("}")[0]
    assert render.time_span("2024-12-10T08:24:35.000Z", "2024-12-10T08:26:24.000Z") == \
        "2024-12-10 08:24:35 → 08:26:24"
    assert render.time_span("2024-12-10T23:59:00Z", "2024-12-11T00:01:00Z") == \
        "2024-12-10 23:59:00 → 2024-12-11 00:01:00"


def test_unexpected_errors_go_to_a_dialog(monkeypatch, capsys):
    from soc.ui import __main__ as entry

    shown = []
    monkeypatch.setattr(sys, "excepthook", sys.excepthook)  # restored after the test
    monkeypatch.setattr(main_window.QMessageBox, "critical", lambda parent, title, text: shown.append(text))
    entry.install_excepthook()
    try:
        raise sqlite3.OperationalError("disk I/O error")
    except sqlite3.OperationalError:
        sys.excepthook(*sys.exc_info())
    assert shown and "disk I/O error" in shown[0]
    assert "OperationalError" in capsys.readouterr().err
