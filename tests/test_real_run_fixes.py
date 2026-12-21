"""Fixes from the first real Claude run (see data/llm-real-report.md). FakeLLM only, no network.

Covered here:

1. attempt_count counts each failed attempt once (an "Invalid user" line and the
   "Failed password for invalid user" line of the same connection are one attempt).
2. Ingest keeps a user name that starts with a space (" 0101").
3. The prompt tells the model the shown lines are a sample, so it must not read timing from them.
4. The metadata has attempts per user name.
5. user_baseline splits before and after the incident.
7. The disconnect-flood rule explanation no longer calls it plain scanning.
8. The metadata lists activity bursts, so duration_minutes cannot hide a long quiet gap.
9. Token usage from the backend is kept and saved.
"""

from __future__ import annotations

import json

import pytest

from soc.correlate import correlate
from soc.correlate.incidents import EventInfo, count_attempts
from soc.detect import detect
from soc.ingest import load_events, parse_syslog
from soc.ingest.classify import extract_user
from soc.llm import FakeLLM, prompt_for_incident
from soc.llm.prompts import EvidenceLine, activity_bursts, attempts_by_user
from soc.llm.summaries import load_summary, summarize_incident
from soc.rag.ask import parse_answer
from soc.ui.render import show_name

# One IP guessing names that do not exist: sshd logs each guess twice (Invalid user, then
# Failed password for invalid user), on the same connection (pid). Plus one probe whose
# connection never reached a password prompt, and one failed password for a real user.
DOUBLE_LOGGED = """\
Dec 10 10:00:00 bastion sshd[2001]: Invalid user alpha from 203.0.113.70 port 40001
Dec 10 10:00:00 bastion sshd[2001]: Failed password for invalid user alpha from 203.0.113.70 port 40001 ssh2
Dec 10 10:00:10 bastion sshd[2002]: Invalid user bravo from 203.0.113.70 port 40002
Dec 10 10:00:10 bastion sshd[2002]: Failed password for invalid user bravo from 203.0.113.70 port 40002 ssh2
Dec 10 10:00:20 bastion sshd[2003]: Invalid user charlie from 203.0.113.70 port 40003
Dec 10 10:00:20 bastion sshd[2003]: Failed password for invalid user charlie from 203.0.113.70 port 40003 ssh2
Dec 10 10:00:30 bastion sshd[2004]: Invalid user delta from 203.0.113.70 port 40004
Dec 10 10:00:30 bastion sshd[2004]: Failed password for invalid user delta from 203.0.113.70 port 40004 ssh2
Dec 10 10:00:40 bastion sshd[2005]: Invalid user echo from 203.0.113.70 port 40005
Dec 10 10:00:40 bastion sshd[2005]: Failed password for invalid user echo from 203.0.113.70 port 40005 ssh2
Dec 10 10:00:50 bastion sshd[2006]: Failed password for root from 203.0.113.70 port 40006 ssh2
Dec 10 10:01:00 bastion sshd[2007]: Failed password for root from 203.0.113.70 port 40007 ssh2
Dec 10 10:01:10 bastion sshd[2008]: Failed password for root from 203.0.113.70 port 40008 ssh2
Dec 10 10:01:20 bastion sshd[2009]: Failed password for root from 203.0.113.70 port 40009 ssh2
Dec 10 10:01:30 bastion sshd[2010]: Failed password for root from 203.0.113.70 port 40010 ssh2
Dec 10 10:01:40 bastion sshd[2011]: Invalid user  0101 from 203.0.113.70 port 40011
"""


@pytest.fixture
def double_logged(conn, write_file):
    """The log above, ingested, detected and correlated. Returns (incidents, connection)."""
    path = write_file(DOUBLE_LOGGED, "double.log")
    load_events(conn, parse_syslog(path, year=2024))
    detect(conn)
    return correlate(conn), conn


# ---------- 1. attempt_count counts each attempt once ----------

def test_count_attempts_skips_invalid_user_lines_of_a_connection_that_failed_a_password():
    infos = [
        EventInfo("1.2.3.4", "alpha", "invalid_user", 1, 2001),
        EventInfo("1.2.3.4", "alpha", "auth_fail", 1, 2001),      # the same guess
        EventInfo("1.2.3.4", "bravo", "invalid_user", 1, 2002),   # no password line: a real probe
        EventInfo("1.2.3.4", "root", "auth_fail", 3, 2003),       # "message repeated 3 times"
        EventInfo("1.2.3.4", None, "preauth_disconnect", 1, 2003),
    ]
    failed, probes, users = count_attempts(infos)

    assert (failed, probes) == (4, 1)
    assert users == {"alpha", "bravo", "root"}


def test_count_attempts_counts_invalid_user_lines_without_a_pid():
    # CSV input has no sshd PID, so nothing can be matched up: each line counts once.
    infos = [EventInfo("1.2.3.4", "alpha", "invalid_user", 1, None),
             EventInfo("1.2.3.4", "alpha", "auth_fail", 1, None)]

    assert count_attempts(infos)[:2] == (1, 1)


def test_incident_attempt_count_is_not_doubled(double_logged):
    incidents, _ = double_logged
    incident = next(inc for inc in incidents if inc.group_key == "ip:203.0.113.70")

    # 10 failed passwords + 1 probe whose connection never reached a password = 11,
    # not 16 (which is what adding every "Invalid user" line gave).
    assert incident.attempt_count == 11
    assert len(incident.evidence) > incident.attempt_count


def test_prompt_attempt_count_matches_the_incident_and_shows_the_breakdown(double_logged):
    incidents, conn = double_logged
    incident = next(inc for inc in incidents if inc.group_key == "ip:203.0.113.70")
    meta = _metadata(prompt_for_incident(conn, incident))

    assert meta["attempt_count"] == incident.attempt_count == 11
    assert meta["attempt_breakdown"]["failed_passwords"] == 10
    assert meta["attempt_breakdown"]["invalid_user_probes_not_already_counted"] == 1


# ---------- 2. user names that start with a space ----------

@pytest.mark.parametrize("message, expected", [
    ("Invalid user  0101 from 203.0.113.70 port 40011", " 0101"),
    ("Failed password for invalid user  0101 from 203.0.113.70 port 40011 ssh2", " 0101"),
    ("Invalid user bob from 203.0.113.70 port 40011", "bob"),
    ("Invalid user  from 203.0.113.70 port 40011", None),        # no name at all
    ("Failed password for root from 203.0.113.70 port 1 ssh2", "root"),
])
def test_user_names_keep_their_leading_space(message, expected):
    assert extract_user(message) == expected


def test_a_name_with_a_leading_space_reaches_the_incident_and_the_prompt(double_logged):
    incidents, conn = double_logged
    incident = next(inc for inc in incidents if inc.group_key == "ip:203.0.113.70")

    assert " 0101" in incident.users
    stored = conn.execute("SELECT user FROM events WHERE raw LIKE '%0101%'").fetchone()[0]
    assert stored == " 0101"  # stored exactly as logged
    assert '" 0101"' in prompt_for_incident(conn, incident).user  # JSON keeps the space visible


def test_display_quotes_a_name_whose_edges_are_whitespace():
    assert show_name(" 0101") == '" 0101"'
    assert show_name("root") == "root"


# ---------- 3. the shown lines are a sample ----------

def test_prompt_says_the_lines_are_a_sample_and_forbids_timing_patterns(double_logged):
    incidents, conn = double_logged
    prompt = prompt_for_incident(conn, incidents[0])

    assert "SAMPLE chosen by code" in prompt.user
    assert "not the real time between events" in prompt.user
    assert "THE SHOWN LINES ARE A SAMPLE" in prompt.system
    assert "Never infer intervals, regularity, rates" in prompt.system


# ---------- 4. attempts per user ----------

def test_attempts_by_user_counts_each_guess_once_and_gives_percentages():
    lines = [
        EvidenceLine(1, "a.log", 1, "2024-12-10T10:00:00.000Z", "invalid_user", "x", 1, "1.2.3.4", "alpha", 1),
        EvidenceLine(2, "a.log", 2, "2024-12-10T10:00:00.000Z", "auth_fail", "x", 1, "1.2.3.4", "alpha", 1),
        EvidenceLine(3, "a.log", 3, "2024-12-10T10:00:01.000Z", "auth_fail", "x", 8, "1.2.3.4", "root", 2),
        EvidenceLine(4, "a.log", 4, "2024-12-10T10:00:02.000Z", "auth_fail", "x", 1, "1.2.3.4", "root", 3),
    ]
    found = attempts_by_user(lines)

    assert found["counted_attempts"] == 10
    assert found["top_users"][0] == {"user": "root", "attempts": 9, "percent_of_counted": 90}
    assert found["top_users"][1] == {"user": "alpha", "attempts": 1, "percent_of_counted": 10}


def test_metadata_has_attempts_by_user(double_logged):
    incidents, conn = double_logged
    meta = _metadata(prompt_for_incident(conn, next(i for i in incidents if i.group_key == "ip:203.0.113.70")))
    top = {item["user"]: item["attempts"] for item in meta["attempts_by_user"]["top_users"]}

    assert top["root"] == 5
    assert top[" 0101"] == 1


# ---------- 8. activity bursts ----------

def test_activity_bursts_split_on_a_long_quiet_gap():
    def line(n, stamp):
        return EvidenceLine(n, "a.log", n, stamp, "auth_fail", "x", 1, "1.2.3.4", "root", 1)

    bursts = activity_bursts([
        line(1, "2024-12-10T09:11:20.000Z"), line(2, "2024-12-10T09:12:44.000Z"),
        line(3, "2024-12-10T11:03:37.000Z"), line(4, "2024-12-10T11:04:45.000Z"),
    ])

    assert len(bursts) == 2
    assert bursts[0] == {"start": "2024-12-10T09:11:20.000Z", "end": "2024-12-10T09:12:44.000Z",
                         "minutes": 1.4, "log_lines": 2}
    assert bursts[1]["start"] == "2024-12-10T11:03:37.000Z"


def test_metadata_lists_the_bursts(double_logged):
    incidents, conn = double_logged
    meta = _metadata(prompt_for_incident(conn, incidents[0]))

    assert meta["activity_bursts"] and meta["activity_bursts"][0]["log_lines"] > 0


# ---------- 7. honest wording for the disconnect flood ----------

def test_disconnect_flood_explanation_does_not_claim_separate_scanning():
    from soc.llm.prompts import RULE_EXPLANATIONS

    text = RULE_EXPLANATIONS["preauth_disconnect_flood"]
    assert "tail of the same password" in text
    assert "do not describe them as separate scanning" in text


# ---------- 9. token usage ----------

class UsageClient:
    """A stub client that reports token usage like the Anthropic backend does."""

    name = "stub"

    def __init__(self):
        self.last_usage = {"input_tokens": 1234, "output_tokens": 567}
        self._fake = FakeLLM()

    def summarize(self, prompt: str, *, system: str | None = None) -> str:
        return self._fake.summarize(prompt, system=system)


def test_token_usage_is_kept_and_saved(double_logged):
    incidents, conn = double_logged
    incident = incidents[0]

    result = summarize_incident(conn, incident, UsageClient())

    assert result.valid
    assert (result.input_tokens, result.output_tokens) == (1234, 567)
    saved = load_summary(conn, incident)
    assert (saved["input_tokens"], saved["output_tokens"]) == (1234, 567)


def test_fake_backend_reports_no_usage(double_logged):
    incidents, conn = double_logged
    result = summarize_incident(conn, incidents[0], FakeLLM())

    assert result.valid
    assert result.input_tokens is None and result.output_tokens is None


# ---------- 6. the log-search answer may not invent IPs or user names ----------

def _rag_reply(answer_text: str) -> str:
    return json.dumps({"answer": answer_text, "found": True,
                       "claims": [{"text": answer_text, "event_ids": [7]}],
                       "incident_ids": [], "next_steps": ["Block the IP."]})


def test_rag_answer_with_an_invented_ip_is_rejected():
    known = '[E7] a.log:7 Failed password for root from 203.0.113.70 port 1 ssh2'
    answer, errors = parse_answer(_rag_reply("The attacker was 198.51.100.9."), [7], [], known)

    assert answer is None
    assert any("198.51.100.9" in error for error in errors)


def test_rag_answer_with_an_invented_user_name_is_rejected():
    known = '[E7] a.log:7 Failed password for root from 203.0.113.70 port 1 ssh2'
    answer, errors = parse_answer(_rag_reply('It targeted user "svc_backup01".'), [7], [], known)

    assert answer is None
    assert any("svc_backup01" in error for error in errors)


def test_rag_answer_with_known_names_is_accepted():
    known = '[E7] a.log:7 Failed password for root from 203.0.113.70 port 1 ssh2'
    answer, errors = parse_answer(_rag_reply('203.0.113.70 guessed user "root".'), [7], [], known)

    assert errors == [] and answer is not None


# ---------- helper ----------

def _metadata(prompt) -> dict:
    block = prompt.user.split("<incident_metadata>\n", 1)[1].split("\n</incident_metadata>", 1)[0]
    return json.loads(block)
