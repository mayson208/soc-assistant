"""HTML for the detail pane and the answer panel (Qt rich text, no Qt imports).

Log lines and model answers are untrusted text: everything is escaped with
html.escape before it goes into the page, and links are only ever built from
numbers (``cite:<event id>``, ``incident:<id>``), never from log text.
"""

from __future__ import annotations

import re
from html import escape

from soc.ui.data import IncidentDetail, LogLine, RuleRollup, short_time

SEVERITY_COLORS = {
    "critical": "#b42318",
    "high": "#c4320a",
    "medium": "#b54708",
    "low": "#475467",
}
HIGHLIGHT = "#fff3c4"
MUTED = "#667085"

_TAG = re.compile(r"\[E(\d+)\]")

CSS = f"""
body {{ font-size: 10pt; color: #1d2939; }}
h2 {{ font-size: 13pt; margin: 0 0 4px 0; }}
h3 {{ font-size: 10.5pt; margin: 14px 0 4px 0; color: #344054; }}
td {{ padding: 2px 8px 2px 0; vertical-align: top; }}
td.key {{ color: {MUTED}; white-space: nowrap; }}
th {{ text-align: left; color: {MUTED}; font-weight: normal; padding: 2px 10px 2px 0; white-space: nowrap; }}
.nw {{ white-space: nowrap; }}
a {{ color: #1d5fa7; text-decoration: none; }}
.muted {{ color: {MUTED}; }}
.mono {{ font-family: Consolas, 'Cascadia Mono', 'DejaVu Sans Mono', monospace; font-size: 9pt; }}
.note {{ color: #93370d; }}
"""


def _loc(line) -> str:
    """'samples/OpenSSH_2k.log:40' for any line object with source_file and line_no."""
    return f"{line.source_file}:{line.line_no}"


def badge(severity: str, score: int | None = None) -> str:
    color = SEVERITY_COLORS.get(severity, MUTED)
    text = severity.upper() + (f" {score}" if score is not None else "")
    return f'<span style="background:{color}; color:white; font-weight:bold; white-space:nowrap;">&nbsp;{escape(text)}&nbsp;</span>'


def link_tags(text: str) -> str:
    """Escape text and turn [E123] tags into citation links."""
    return _TAG.sub(lambda m: f'<a href="cite:{m.group(1)}">[E{m.group(1)}]</a>', escape(text or ""))


def cite_links(event_ids, lines_by_id: dict[int, LogLine] | None = None) -> str:
    """'[E12 samples/x.log:40] [E13 ...]' as links."""
    parts = []
    for event_id in event_ids:
        event_id = int(event_id)
        line = (lines_by_id or {}).get(event_id)
        label = f"E{event_id} {_loc(line)}" if line else f"E{event_id}"
        parts.append(f'<a href="cite:{event_id}">[{escape(label)}]</a>')
    return " ".join(parts)


def _row(key: str, value: str) -> str:
    return f'<tr><td class="key">{escape(key)}</td><td>{value}</td></tr>'


def show_name(value) -> str:
    """A value for display, with invisible edges made visible.

    sshd really logs user names with a leading space (" 0101"). Those are stored exactly as
    logged, so the display quotes any name whose edges are whitespace instead of hiding it.
    """
    text = str(value)
    return f'"{text}"' if text != text.strip() else text


def _list(values: list, limit: int = 12) -> str:
    shown = ", ".join(escape(show_name(v)) for v in values[:limit])
    more = len(values) - limit
    return (shown + (f' <span class="muted">(+{more} more)</span>' if more > 0 else "")) or '<span class="muted">none</span>'


def line_rows(lines: list[LogLine], highlight: int | None = None) -> str:
    """Evidence lines as table rows; each row has an anchor E<id> to scroll to."""
    rows = []
    for line in lines:
        style = f' style="background:{HIGHLIGHT};"' if line.event_id == highlight else ""
        first_line = (line.raw or "").splitlines()[0] if line.raw else ""
        rows.append(
            f'<tr{style}><td class="mono"><a name="E{line.event_id}" href="cite:{line.event_id}">'
            f'{escape(_loc(line))}</a></td>'
            f'<td class="mono muted">{escape(line.event_type)}</td>'
            f'<td class="mono">{escape(first_line)}</td></tr>')
    return "".join(rows)


def time_span(first: str, last: str) -> str:
    """'2024-12-10 08:24:35 → 08:26:24' (the date is repeated only when it changes)."""
    start, end = short_time(first), short_time(last)
    if start[:10] == end[:10]:
        end = end[11:]
    return start if start == end or not end else f"{start} → {end}"


def rollup_table(rollup: list[RuleRollup]) -> str:
    """One row per rule. Cells never wrap (class nw), so the columns stay readable in narrow panes."""
    if not rollup:
        return '<p class="muted">No alert rows found.</p>'
    head = ("<tr><th>#</th><th>Rule</th><th>Severity</th><th>MITRE</th><th>Alerts</th>"
            "<th>Lines</th><th>Attempts</th><th>Time (UTC)</th></tr>")
    body = "".join(
        f"<tr><td class='nw'>{escape(r.number)}</td><td class='nw'>{escape(r.rule)}</td>"
        f"<td class='nw'>{badge(r.severity)}</td><td class='nw'>{escape(r.mitre)}</td>"
        f"<td class='nw'>{r.alerts}</td><td class='nw'>{r.lines:,}</td><td class='nw'>{r.attempts:,}</td>"
        f"<td class='nw'>{escape(time_span(r.first, r.last))}</td></tr>"
        for r in rollup)
    return f"<table>{head}{body}</table>"


def _technique_name(technique: dict) -> str:
    """' Brute Force' after the id, or nothing when the name only repeats the id."""
    name = str(technique.get("name") or "")
    return "" if not name or name == str(technique.get("id", "")) else f" {escape(name)}"


def summary_html(summary: dict | None, lines_by_id: dict[int, LogLine]) -> str:
    """The AI summary section (or a hint that there is none yet)."""
    if not summary:
        return ('<a name="summary"></a><h3>AI summary</h3><p class="muted">No summary yet. Press <b>Summarize</b> to ask the '
                'selected model. Rules found this incident; the AI only explains it.</p>')
    head = f'<a name="summary"></a><h3>AI summary <span class="muted">({escape(str(summary.get("model", "")))})</span></h3>'
    if summary.get("status") != "valid":
        reasons = "".join(f"<li>{escape(str(e))}</li>" for e in summary.get("errors") or [])
        return (head + '<p class="note">The last answer failed the citation checks twice, so it is not shown.'
                f"</p><ul>{reasons}</ul>")
    answer = summary.get("answer") or {}
    parts = [head]
    if summary.get("stale"):
        parts.append('<p class="note">This incident changed after it was summarized. Summarize again.</p>')
    title = answer.get("title") or summary.get("title") or ""
    parts.append(f"<p><b>{link_tags(title)}</b></p>")
    parts.append(f"<p>{link_tags(answer.get('summary') or summary.get('summary') or '')}</p>")

    facts = []
    outcome = answer.get("outcome")
    if isinstance(outcome, dict) and outcome.get("value"):
        facts.append(_row("Outcome", escape(str(outcome["value"]).replace("_", " ")) + " "
                          + cite_links(outcome.get("event_ids") or [], lines_by_id)))
    confidence = answer.get("confidence")
    if isinstance(confidence, dict) and confidence.get("level"):
        facts.append(_row("Confidence", f"{escape(str(confidence['level']))} – {link_tags(confidence.get('reason', ''))}"))
    if answer.get("severity_explanation"):
        facts.append(_row("Severity", link_tags(answer["severity_explanation"])))
    if facts:
        parts.append(f"<table>{''.join(facts)}</table>")

    techniques = answer.get("attack_techniques") or []
    if techniques:
        items = "".join(
            f"<li><b>{escape(str(t.get('id', '')))}</b>{_technique_name(t)}: "
            f"{link_tags(str(t.get('why', '')))} {cite_links(t.get('event_ids') or [], lines_by_id)}</li>"
            for t in techniques if isinstance(t, dict))
        parts.append(f"<p><b>Techniques</b></p><ul>{items}</ul>")

    for key, label in (("containment", "Containment"), ("investigation", "Investigate"), ("hardening", "Hardening"),
                       ("next_steps", "Next steps")):
        actions = answer.get(key) or []
        if not actions:
            continue
        items = []
        for action in actions:
            if isinstance(action, dict):
                priority = f' <span class="muted">[{escape(str(action.get("priority", "")))}]</span>' \
                    if action.get("priority") else ""
                items.append(f"<li>{link_tags(str(action.get('action', '')))}{priority}"
                             f"<br><span class='muted'>{link_tags(str(action.get('why', '')))}</span></li>")
            else:
                items.append(f"<li>{link_tags(str(action))}</li>")
        parts.append(f"<p><b>{label}</b></p><ul>{''.join(items)}</ul>")

    claims = answer.get("claims") or summary.get("claims") or []
    if claims:
        items = "".join(f"<li>{link_tags(str(c.get('text', '')))} {cite_links(c.get('event_ids') or [], lines_by_id)}</li>"
                        for c in claims if isinstance(c, dict))
        parts.append(f"<p><b>Evidence for each claim</b></p><ul>{items}</ul>")
    gaps = answer.get("data_gaps") or []
    if gaps:
        parts.append("<p><b>Data gaps</b></p><ul>" + "".join(f"<li>{link_tags(str(g))}</li>" for g in gaps) + "</ul>")
    return "".join(parts)


def incident_html(detail: IncidentDetail, highlight: int | None = None) -> str:
    """The whole detail pane for one incident."""
    inc = detail.incident
    lines_by_id = {line.event_id: line for line in detail.lines + detail.extra_lines}
    meta = [
        _row("Incident", f"#{inc.id} <span class='muted mono'>{escape(inc.incident_key[:12])}</span>"),
        _row("Severity", f"{badge(inc.severity, inc.score)} score {inc.score}/10"
             + (f" (+{inc.volume_bump} volume)" if inc.volume_bump else "")),
        _row("Time (UTC)", f"{escape(short_time(inc.start_time))} → {escape(short_time(inc.end_time))}"),
        _row("Grouped on", escape(inc.group_key)),
        _row("Source IPs", _list(inc.src_ips)),
        _row("Users", _list(inc.users)),
        _row("MITRE ATT&CK", _list(inc.mitre)),
        _row("Attempts", f"{inc.attempt_count:,} failed login attempts "
                         "(each guess counted once)"),
        _row("Outcome", "no successful login seen" if inc.no_success_observed
             else "<b>a successful login is in the evidence</b>"),
    ]
    if inc.noise:
        meta.append(_row("Noise", "background noise (only failed root logins); not summarized"))
    if inc.related_incidents:
        meta.append(_row("Related", f"{len(inc.related_incidents)} IP incident(s) overlap this one"))

    shown = len(detail.lines)
    if shown < detail.total_lines:
        count = f"{shown:,} of {detail.total_lines:,} lines shown"
    else:
        count = f"{detail.total_lines:,} lines"
    parts = [
        f"<style>{CSS}</style>",
        f"<h2>{escape(inc.title)}</h2>",
        f"<table>{''.join(meta)}</table>",
        "<h3>Rules that fired</h3>", rollup_table(detail.rollup),
        summary_html(detail.summary, lines_by_id),
        f'<h3>Evidence <span class="muted">({count})</span></h3>',
        f"<table>{line_rows(detail.lines, highlight)}</table>",
    ]
    if detail.extra_lines:
        parts += ['<h3>Context lines cited by the summary</h3>',
                  f"<table>{line_rows(detail.extra_lines, highlight)}</table>"]
    return "".join(parts)


def context_html(event_id: int, lines: list[LogLine]) -> str:
    """A log line that is in no incident, with its neighbours."""
    if not lines:
        return f"<style>{CSS}</style><p class='muted'>Event E{event_id} is not in this database.</p>"
    target = next((line for line in lines if line.event_id == event_id), lines[0])
    return (f"<style>{CSS}</style><h2>Log line {escape(_loc(target))}</h2>"
            "<p class='muted'>This line is not part of any incident. Neighbouring lines from the same file:</p>"
            f"<table>{line_rows(lines, event_id)}</table>")


def answer_html(result) -> str:
    """The answer to a log question (a soc.rag AskResult) with clickable citations."""
    retrieval = result.retrieval
    lines_by_id = {line.event_id: line for line in retrieval.lines}
    parts = [f"<style>{CSS}</style>"]
    found = (f"Searched {retrieval.candidate_chunks:,} matching chunks; {len(retrieval.lines)} lines shown "
             f"to the model; {retrieval.incidents_total} matching incident(s).")
    filters = retrieval.filters.describe()
    if filters:
        found += " Filters: " + escape(", ".join(f"{k}={v}" for k, v in filters.items()))
    for note in retrieval.notes:
        parts.append(f"<p class='note'>{escape(note)}</p>")

    if result.status == "no_data":
        parts.append(f"<p>{escape(result.answer.answer)}</p>")
        parts.append(f"<p class='muted'>{found}</p>")
        return "".join(parts)
    if result.status != "valid":
        reasons = "".join(f"<li>{escape(e)}</li>" for e in result.errors)
        parts.append(f"<p class='note'>The answer failed the citation checks after {result.attempts} call(s) "
                     f"and is not shown.</p><ul>{reasons}</ul><p class='muted'>{found}</p>")
        return "".join(parts)

    answer = result.answer
    parts.append(f"<p>{link_tags(answer.answer)}</p>")
    if answer.claims:
        items = "".join(f"<li>{link_tags(c['text'])}<br>{_claim_lines(c['event_ids'], lines_by_id)}</li>"
                        for c in answer.claims)
        parts.append(f"<p><b>Evidence</b></p><ul>{items}</ul>")
    if answer.incident_ids:
        by_id = {inc["incident_id"]: inc for inc in retrieval.incidents}
        items = "".join(
            f'<li><a href="incident:{int(i)}">#{int(i)}</a> {badge(by_id[i]["severity"], by_id[i]["score"])} '
            f'{escape(by_id[i]["title"])}</li>' for i in answer.incident_ids if i in by_id)
        parts.append(f"<p><b>Incidents</b></p><ul>{items}</ul>")
    if answer.next_steps:
        parts.append("<p><b>Next steps</b></p><ul>" + "".join(f"<li>{link_tags(s)}</li>" for s in answer.next_steps)
                     + "</ul>")
    parts.append(f"<p class='muted'>{escape(str(result.model))}, {result.attempts} call(s). {found}</p>")
    return "".join(parts)


def _claim_lines(event_ids, lines_by_id: dict[int, LogLine]) -> str:
    rows = []
    for event_id in event_ids:
        line = lines_by_id.get(int(event_id))
        raw = escape((line.raw or "").splitlines()[0]) if line and line.raw else ""
        label = escape(_loc(line)) if line else f"E{int(event_id)}"
        rows.append(f'<span class="mono"><a href="cite:{int(event_id)}">{label}</a> {raw}</span>')
    return "<br>".join(rows)
