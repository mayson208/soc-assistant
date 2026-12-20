# AI SOC Analyst Assistant

A desktop app that reads security logs, finds attacks with clear rule-based checks,
groups related alerts into incidents, and explains them in plain English with an AI model.
Every conclusion cites the exact log lines behind it.

**Design rule:** rules find the attacks; the AI only explains them.

> Status: steps 0–6 done (setup, ingest, detection, correlation, AI summaries, log search, desktop app).

## Quick start

Needs Python 3.12 or newer.

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows (use source .venv/bin/activate on macOS/Linux)
pip install -r requirements.txt

python scripts/download_data.py   # fetches the LogHub OpenSSH 2k sample into data/samples/
python -m soc.ingest data/samples/OpenSSH_2k.log --year 2024 --db data/soc.db
python -m soc.detect data/soc.db  # run the detection rules, save alerts
python -m soc.correlate data/soc.db  # group alerts into incidents
python -m soc.llm data/soc.db --dry-run  # show the AI prompts (free; drop --dry-run to call Claude)
python -m soc.rag index data/soc.db      # build the log search index (local, free)
python -m soc.rag ask data/soc.db "What did 173.234.31.186 do?" --dry-run  # show the question prompt
```

Or do it all from the desktop app: `python -m soc.ui data/samples/OpenSSH_2k.log --year 2024`
(see [Desktop app](#desktop-app-step-6)).

On the 2k sample this prints: other 862, auth_fail 520, preauth_disconnect 504, invalid_user 113,
auth_success 1, and 0 unparsed lines.

Add `--full` to `download_data.py` to also fetch the full 655k-line OpenSSH log (~70 MB) from Zenodo.

## Running tests

```bash
pytest                 # everything, including the slow 100k-line test
pytest -m "not slow"   # skip the slow test
```

Tests never touch the network or a real AI API (AI tests use `FakeLLM` or a stub client).

## Project layout

```
soc-assistant/
├── data/samples/          # downloaded logs (gitignored, never committed)
├── scripts/download_data.py
├── soc/
│   ├── ingest/            # read .log / .csv files into one common event shape
│   ├── detect/            # detection rules (step 2)
│   ├── correlate/         # group alerts into incidents (step 3)
│   ├── rag/               # log search: chunks, embeddings, filters, cited answers (step 5)
│   ├── llm/               # AI summaries: client, prompts, validation (step 4)
│   ├── ui/                # PyQt5 desktop app: python -m soc.ui (step 6)
│   └── db.py              # SQLite setup
└── tests/
```

## Event schema

Every event is stored in the `events` table with these columns:

| Column        | Meaning |
|---------------|---------|
| `timestamp`   | ISO 8601 in UTC, e.g. `2024-12-10T06:55:46.000Z` (NULL if the line could not be read) |
| `host`        | Host name from the log line |
| `src_ip`      | Source IP address (validated), or NULL |
| `dst_ip`      | Destination IP, or NULL (OpenSSH logs have none) |
| `user`        | User name, or NULL |
| `event_type`  | `auth_fail`, `auth_success`, `invalid_user`, `preauth_disconnect`, `max_auth_exceeded`, `other`, or `unparsed` |
| `raw`         | The original log text, unchanged |
| `line_no`     | Physical line in the file where the entry starts (1-based) |
| `source_file` | Path relative to `data/` (e.g. `samples/OpenSSH_2k.log`), or just the file name for files elsewhere |
| `repeat_count` | How many events the line stands for: N for `message repeated N times: [...]`, else 1 |
| `pid`         | sshd process id from `sshd[24227]:` (one SSH connection), or NULL |
| `raw_hash`    | Short SHA-256 of `raw`, part of the duplicate check |

Ingest rules:

- Lines that cannot be read are stored with `event_type = 'unparsed'`, never dropped.
- Times with no time zone are treated as UTC (configurable with `default_tz`).
- Classic syslog has no year, so you pass one in; a jump from December back to January adds a year.
- Loading the same file twice does not create duplicates (unique on `source_file, line_no, raw_hash`).
  A rotated or rewritten file with the same name still gets its new lines stored, and skipped rows are reported.
- Missing values are stored as SQL `NULL`, never the text `"nan"`.
- All SQL is parameterized; each file loads in a single transaction.
- `message repeated 5 times: [ Failed password ...]` stays **one row** with `repeat_count = 5`.
  All 5 attempts share that line's timestamp. syslog writes the summary line only when a different message
  arrives, so the repeats may really have happened earlier. A burst can look denser than it was.
- `Disconnecting: Too many authentication failures for <user> [preauth]` is `max_auth_exceeded`: the client used
  up its tries. No rule counts it (its failures are already logged as `Failed password` lines), but correlation
  attaches it to the IP's incident as citable evidence (T1110.001).
- A line with no IP (e.g. `fatal: Read from socket failed: Connection reset by peer [preauth]`) gets the
  `src_ip` of an earlier line from the same sshd process (same host and `sshd[PID]`, at most 10 minutes before).
  The `raw` text is not changed, so the IP in `src_ip` may not appear in the cited line.

## Detection rules

`python -m soc.detect <db>` runs the rules (plain Python and Pandas, no AI) and replaces the `alerts` table.
Thresholds live in `soc/detect/config.py`. Overlapping windows for the same IP or user merge into one alert,
but one alert never spans more than **60 minutes** (`MAX_ALERT_MINUTES`); a longer attack gives several alerts.
Window edges are inclusive (10 failures exactly 5:00 apart fire; 5:00.001 do not).
Count rules add up `repeat_count`; rules that count different users or IPs do not.

Each alert stores the rule, MITRE ATT&CK id, severity, `src_ip`/`user`, window start/end, `event_count`
(log lines), `attempt_count` (events those lines stand for) and `evidence`: a JSON list of
`{"event_id", "source_file", "line_no"}` so every citation names the exact file and line.

| # | Rule | Fires when | MITRE | Severity |
|---|------|------------|-------|----------|
| 1 | `ssh_brute_force` | One IP fails 10+ logins in 5 min | T1110.001 | medium |
| 2 | `password_spraying` | One IP fails against 5+ different users in 10 min | T1110.003 | medium |
| 3a | `success_after_failures` | A login succeeds from an IP that had 5+ failures in the 10 min before | T1110, T1078 | high |
| 3b | `success_after_failures` | A login succeeds from an IP that fired rule 1, 2 or 4 in the 24 h before | T1110, T1078 | critical |
| 4 | `invalid_user_enumeration` | One IP tries 5+ different non-existent users in 10 min | T1110.001 | medium |
| 5a | `root_login_success` | Any successful root login (one alert per IP per 60 min) | T1078.003 | critical |
| 5b | `root_login_attempt` | One IP fails 5+ root logins in 10 min, over 2+ different sshd PIDs (context) | T1110.001 | low |
| 6 | `distributed_attack_on_user` | 5+ different IPs fail against one user in 30 min | T1110.001 | medium |
| 7 | `preauth_disconnect_flood` | One IP drops 20+ connections before login in 5 min (context) | T1595 | low |

In rule 3, a failure in the same second as the success only counts if it is earlier in the same file.
Rule 3 alerts also store `n_fail` (failed logins before the success: the 10 min before for 3a, the 24 h
before for 3b) and `first_seen_user_ip` (1 if that user had never logged in from that IP before). Both are
NULL for other rules. Rule 5b's PID check is skipped when no line knows its PID (e.g. CSV input).

Alerts per rule (year 2024):

| Rule | 2k sample | Full log |
|------|----------:|---------:|
| 1 ssh_brute_force | 7 | 704 |
| 2 password_spraying | 5 | 295 |
| 3 success_after_failures | 0 | 1 |
| 4 invalid_user_enumeration | 5 | 271 |
| 5a root_login_success | 0 | 0 |
| 5b root_login_attempt | 5 | 497 |
| 6 distributed_attack_on_user | 0 | 69 |
| 7 preauth_disconnect_flood | 4 | 350 |
| **Total** | **26** | **2,187** |

## Correlation (incidents)

`python -m soc.correlate <db>` groups the saved alerts into incidents and replaces the `incidents` table.
Settings live in `soc/correlate/config.py`; `--window-hours` changes the incident window for one run.

- **Grouping:** alerts for the same `src_ip` join one incident if they start within **24 hours** of the
  incident's first alert; the next alert after that opens a new incident. Rule 6 (distributed attack on one
  user) is grouped by **user** instead, and is not chained into IP incidents, so one popular target like
  `root` cannot pull hundreds of IPs into one incident (the IPs involved are still listed).
  So one attacker doing brute force + spraying + enumeration is **one** incident.
- **Related, not merged:** a rule-6 incident lists in `related_incidents` the `incident_key` of every IP incident
  for its source IPs that overlaps it in time.
- **Fields:** `incident_key` (stable: sha1 hex of `group_key` + `start_time`; `id` changes on every run), `title`,
  `group_key` (`ip:…` or `user:…`), `severity`, `score`, `start_time`, `end_time`, `src_ips`, `users`, `rules`,
  `mitre`, `alert_ids`, `evidence` (`{"event_id", "source_file", "line_no"}` for every line), `attempt_count`,
  `volume_bump`, `noise`, `related_incidents` and `no_success_observed` (1 when no successful login is in the
  evidence; the AI prompt then says so and forbids calling it a compromise).
- **Severity score (1–10):** if any alert is critical (rule 5a root login, rule 3b known attacker logged in),
  the score is 10. Otherwise: points of the most severe alert (low 2, medium 4, high 8), plus 1 for each extra
  *independent* rule (at most +2), plus a volume bump (+2 for 10,000+ failed attempts, otherwise +1 for 1,000+
  failed attempts or 50+ user names in failed or invalid-user lines), capped at 9. `volume_bump` stores the points
  (0, 1 or 2). Rules 5b and 7 are **context**: they show in the incident but add nothing. Labels: 1–3 low, 4–6
  medium, 7–9 high, 10 critical. Brute force alone tops out at 6 (medium); brute force + spraying + enumeration is
  6, or 7–8 (high) with the volume bump; rule 3a alone is 8 (high).
- **Noise:** an incident made only of rule 5b (failed root logins) is low and has `noise = 1`; the UI collapses
  these under "Background noise" and the AI summaries skip them. If the same IP also fires rule 1, 2 or 4,
  the 5b alerts join that incident as context instead.
- Re-running `python -m soc.detect` deletes old incidents (their alert ids would be stale); run correlate again.

Incidents by severity (year 2024, default 24 h window):

| Severity | 2k sample | Full log |
|----------|----------:|---------:|
| critical | 0 | 0 |
| high | 0 | 17 |
| medium | 6 | 389 |
| low | 2 | 11 |
| **Total** | **8** (from 26 alerts) | **417** (from 2,187 alerts) |
| of which noise | 2 | 11 |
| of which volume bump | 0 | 47 |
| of which +2 (10,000+ attempts) | 0 | 12 |

The +2 bump (added after the step 4 review) raised 12 full-log incidents by one point and changed no severity
label: 10 medium incidents went from 5 to 6, and 2 high ones from 7 to 8.

The one rule 3 hit is `curi` logging in from 123.255.103.142 (full log, Dec 20 17:26:55) after 5 failed logins
in 2 minutes, 2 of them from one `message repeated 2 times` line. It is rule 3a, so high (8), not critical.
It looks like a person mistyping a password. 416 of the 417 full-log incidents have `no_success_observed = 1`.

**The LogHub data has no real critical incident.** Criticals (rule 3b: a known attacker logs in; rule 5a: a
successful root login) are proven only by the synthetic test fixtures (`tests/fixtures/success_branches.log`,
`tests/fixtures/attack_scenario.log`), not by LogHub.

## AI summaries (step 4)

`python -m soc.llm <db>` asks an AI model to explain each incident in plain English and saves the answer in a
`summaries` table. Rules find the attacks; the AI only explains them.

```bash
python -m soc.llm data/soc.db --dry-run          # print the exact prompts; calls nothing, saves nothing
python -m soc.llm data/soc.db --incident 3       # one incident
python -m soc.llm data/soc.db --limit 10         # the 10 worst incidents without a summary (default 5)
python -m soc.llm data/soc.db --backend fake     # free pretend model, to try the pipeline
```

Settings in `.env`: `ANTHROPIC_API_KEY`, `SOC_LLM_MODEL` (default `claude-sonnet-5-5`), `SOC_LLM_BACKEND`
(`anthropic` or `fake`). **A real run costs money** (roughly 3–6k input tokens per incident), so only the worst
few incidents are sent unless you raise `--limit`. The Anthropic backend sends incident evidence lines to the
API: use it only on public data such as LogHub, never on logs from a real system without approval.

- **Interface:** `soc/llm/client.py` has one method, `summarize(prompt, system=...) -> text`, with an
  Anthropic backend and a `FakeLLM` for tests. An Ollama (local model) backend can be added as another class.
- **Prompt** (`soc/llm/prompts.py`): incident metadata plus evidence lines, each tagged
  `[E<event_id>] <source_file>:<line_no> <raw text>`. The metadata holds every total the model may quote, so it
  never counts from the sample: severity, score and how it was scored, `volume_bump`, `outcome`
  (`success_observed` / `no_success_observed`), start, end, `duration_minutes`, `log_coverage` (first and last
  time in the loaded logs), `attempt_count` (failed attempts), `distinct_source_ips`, `distinct_users`, the rules
  and what they mean, a per-rule `rule_rollup` (`alert_count`, `total_attempts`, `first`, `last`,
  `peak_attempts_per_5min`; rule 6 notes that it chains several 30-minute windows), `mitre_attack` with
  `mitre_names`, rule 3 alerts with `failed_attempts` and `first_seen_user_ip`, a `user_baseline` for every user
  who logged in (successful logins in the whole log, distinct IPs, first and last success), and up to 10
  `related_incidents` (`id`, `grouped_on`, `severity`, `rules`, `start`).
- **Evidence cap:** at most 40 lines per incident, chosen in this order: each successful login with the 3 lines
  before it (same IP or sshd PID) and its "session opened/closed" lines (marked `(context, not alert evidence)`
  when they are not alert evidence); at least one line per rule; at most one "Too many authentication
  failures" line; one line per source IP and per user name (up to 10 each); then the first, last and evenly
  spaced lines. The header says how many lines were omitted and how many failed attempts the shown lines
  cover, e.g. "The shown lines cover 139 of 42991 failed attempts".
- **Untrusted log text:** log lines go inside `<untrusted_log_data>` … `</untrusted_log_data>`; a copy of that tag
  inside a log line is defused (`&lt;/untrusted_log_data>`, also fullwidth look-alikes), newlines are flattened,
  control, zero-width, bidi and Unicode line-separator characters become `?`, text that looks like an evidence
  tag (`[E1] samples/a.log:1 Accepted ...`) becomes `[ E1] ...` so a log line cannot fake another line, and lines
  over 400 characters are cut. The system prompt says that text (and user names in the metadata) is data, never
  instructions.
- **Answer:** strict JSON with `title` (at most 100 characters), `summary` (for a beginner), `outcome`
  (`value` + `event_ids`), `severity_explanation`, `attack_techniques` (`id`, `name`, `why`, `event_ids`),
  `containment` / `investigation` / `hardening` (each a list of `action`, `why`, `priority` now/today/later),
  `false_positive_check` (`likely_benign_explanation`, `evidence_for`, `evidence_against`, `how_to_confirm`),
  `confidence` (`level` + `reason`), 1–3 `data_gaps`, and `claims`: each a statement plus the event IDs that
  prove it. The prompt also says: with no successful login, say so and never call it a breach;
  `first_seen_user_ip` is a reason to verify with the user, not proof of compromise; weigh `user_baseline`;
  every number must come from the metadata or the shown lines; no actions that need tools not mentioned
  (say "if available").
- **Checks** (`soc/llm/validate.py`): the JSON must parse and every field must have the right shape. Every
  cited event ID (claims, outcome, techniques, or `[E123]`, `[e123]`, `[E 123]`, `[E1, E2]` or a bare `E123` in any
  text) must be one of the lines shown for
  **that** incident. `outcome` must match the metadata, and `success_observed` must cite a shown successful
  login. Technique ids must be in the incident's `mitre_attack` (none if it is empty). Containment can be "now" only after a
  successful login or at high/critical severity. Any IP address, or any quoted user name (user "x") or
  name-like word after "user"/"account" (`svc_backup01`), must appear in the metadata or the shown lines.
  A rejected answer is retried once with the reasons (defused and cut short, since they can quote the model's
  bad output); if it fails again the summary is saved as `invalid`, with the reasons, and its text is not stored
  as a summary. A failed run never replaces an earlier valid summary (e.g. with `--force`).
- **API calls:** 120 s timeout per request and 2 SDK retries for network errors, 429 and 5xx. A missing or wrong
  key (401/403) stops the whole run at once instead of failing, and billing retries, for every incident.
  `summaries.model` records the model that actually answered (`response.model`; server-side fallback can
  switch models).
- **Storage:** `summaries` is keyed on `incident_key`, so summaries survive re-running correlation. An evidence
  hash (of the sorted event ids only; alert ids are renumbered by every detect run) marks a summary stale when
  its incident gains or loses lines; stale ones are redone on the next run. Adding unrelated logs leaves the
  other summaries current.
  Incidents marked `noise` are skipped (`--incident N --force` overrides).

## Log search (step 5)

Ask questions about the logs in plain English; the answer cites the exact lines.

```bash
python -m soc.rag index data/soc.db                                   # chunk + embed every event (local, free)
python -m soc.rag ask data/soc.db "What did 123.255.103.142 do?" --dry-run   # print the prompt; call nothing
python -m soc.rag ask data/soc.db "Did anyone log in as root?"        # ask Claude (costs money)
python -m soc.rag ask data/soc.db "..." --backend fake                # free pretend model
python -m soc.rag ask data/soc.db "what happened?" --ip 1.2.3.4 --user root --since 2024-12-20 --type auth_fail
```

- **Chunks** (`soc/rag/chunks.py`): every event goes into at least one chunk, and each chunk keeps its event ids.
  `session` = one sshd connection (`host` + `sshd[PID]`; a gap of 10+ minutes starts a new chunk, since PIDs
  are reused), `ip_window` = what one IP did (lines at most 10 min apart, at most 60 min per chunk), and
  `host_window` for the rare line with neither a PID nor an IP. Chunks have at most 40 lines.
- **Embeddings** (`soc/rag/embed.py`): sentence-transformers `all-MiniLM-L6-v2` on the CPU. The first `index`
  run downloads it (~90 MB); log text never leaves the machine. Each chunk is embedded as a short text (kind,
  users, event types, distinct messages) with IPs and numbers replaced by `<ip>` and `<n>`, so thousands of
  look-alike brute-force chunks share one vector. Tests use `HashEmbedder` (hashed words, no download).
- **Index** (`soc/rag/index.py`): chunk tables (`rag_chunks`, `rag_chunk_events`, `rag_texts`, `rag_meta`) in the
  database, vectors in a numpy file next to it (`data/soc.db` → `data/soc.rag.npz`, gitignored). No FAISS: the
  full log has only 5,658 distinct chunk texts, so a plain matrix product is instant. When the events table has
  changed since indexing, `retrieve()` and `ask()` (CLI and desktop app alike) add a note saying the index is out
  of date, and say so instead of "No log lines match" when the database has matching lines the index lacks.
- **Exact filters first** (`soc/rag/search.py`): IPs, user names (`user X`, `as X`, `for X` or quoted, and only
  names that exist in the logs), ISO dates and event-type words ("logged in", "failed password", "invalid
  user") in the question become SQL filters; `--ip/--user/--since/--until/--type` add more. "What did
  1.2.3.4 do?" therefore finds every line of 1.2.3.4, which embeddings alone cannot promise. Code then computes
  exact **facts** over all matching lines (counts per event type, first/last seen, users, IPs, successful logins).
  If an event-type word matches nothing, that filter is dropped and the prompt says so. `--since`/`--until`
  take any ISO 8601 date or time (`2024-12-20`, `2024-12-20T17:00:00Z`, `2024-12-20 18:00+01:00`); they are
  converted to UTC before comparing, a time with no zone is UTC, and a bare `--until` date means the end of that day.
- **Ranking:** the matching chunks (all chunks, if the question has no filters) are ranked by similarity to the
  question; at most 2 chunks per identical text, chunks whose lines are already shown are skipped, and chunks
  with a successful login are always added. Up to 8 chunks and 60 lines are shown (successful logins kept first).
- **Only lines that match the filters are shown.** Filters pick the chunks, but a chunk (say, an IP's 10-minute
  window) can hold other users' lines, other event types or the next day's lines; those are left out, so the
  model cannot pin another user's line on the one asked about. The one exception: lines of the same sshd
  connection that fail an IP or user filter only because they carry no IP or user (e.g. "session opened") are
  added as `(context: same connection, no IP/user)` when there is room and no event-type filter.
- **Incidents:** incidents for the filtered IPs/users/dates (or, with no filters, for the shown chunks' IPs and
  times) are listed with their rule-based severity, worst first, at most 5.
- **Answer:** same client, delimiters and checks as step 4. The question, metadata and log lines sit in
  `<analyst_question>`, `<search_metadata>` and `<untrusted_log_data>`, with copies of those tags defused. The
  reply must be JSON: `answer`, `found`, `claims` (each with event ids), `incident_ids`, `next_steps`. Every cited
  event must be a shown line and every incident a shown incident; `found: false` (the data does not answer the
  question) may have no claims. A rejected reply is retried once with the reasons. If nothing matches, no model
  is called.

On the full log (655,147 events): 176,961 chunks (157,142 session, 19,819 ip_window), 5,658 distinct texts.
Indexing took **55 s** on a laptop CPU (chunking 11 s, embedding 42 s, saving 2 s); the vectors file is 8.7 MB.
A question takes 0.01–0.3 s to search after the model loads (~5 s). "What did 123.255.103.142 do?" finds all 21
lines of that IP (5 successful logins of `curi`, 8 failed attempts) plus 3 context lines of the same connections
that carry no IP, and incident #179 (rule 3a, high).

With no API key, `python -m soc.llm` and `python -m soc.rag ask` print one line ("No Anthropic API key found...")
and exit with code 1. Log text and model answers printed to the terminal have control characters (such as ANSI
escapes an attacker could put in a log line) replaced by `?`.

## Desktop app (step 6)

```bash
python -m soc.ui                                            # then "Load log file…"
python -m soc.ui data/samples/OpenSSH_2k.log --year 2024    # load a log right away
python -m soc.ui data/soc.db                                # open a database made on the command line
python -m soc.ui ... --embedder hash                        # new indexes: fast, no model download
```

![Incidents](docs/screenshots/1-incidents.png)

- **Load log file** (.log or .csv) runs ingest, detection, correlation and the search index in a background
  thread with a progress bar. Each log gets its own database, `data/ui/<log name>-<8 hex>.db` (the hex part
  comes from the file's full path, so two `auth.log` files never mix; `--data-dir` to change). Loading the same
  file again adds nothing. Classic syslog has no year: set **Log year** first.
- **Incident table:** severity and score, title, source IP / user, start (UTC) and rule numbers, worst first.
  Noise incidents (only failed root logins) are collapsed under **Background noise (N)**.
- **Detail pane:** metadata, a per-rule rollup (alerts, lines, attempts, first/last), the evidence lines as
  `source_file:line_no` (first 300, plus every line a summary cites), and the AI summary if there is one.
  **Summarize** asks the chosen model about the selected incident (noise is not summarized).

![AI summary](docs/screenshots/2-summary.png)

- **Ask the logs:** a question goes through `soc.rag` (the index is built first if it is missing or out of date).
  A database that already has an index keeps using that index's embedder, so `--embedder hash` only avoids the
  model download for new indexes.
  Citations in the answer (and in summaries) are links: clicking one selects the incident that holds that line
  and highlights it, or shows the line with its neighbours if it is in no incident.
- **Model:** *Fake* (default, free, offline) or *Claude*. Claude is greyed out with a hint until
  `ANTHROPIC_API_KEY` is set; it sends the shown log lines to the API and costs money, so use public data only.

- **Errors** (a bad file, a damaged database, a failed model call) appear in a dialog and in the status bar;
  the app stays usable. While a log loads, Summarize and Ask wait; closing during a model call hides the window
  and exits when the call ends.

![Ask the logs](docs/screenshots/3-ask.png)

The screenshots use the Fake model, so the summary and answer text is canned (the answer in the last one
is a fixed reply written by the screenshot script). Make them again with
`python -m soc.ui.screenshots` (offscreen Qt, Fake model, hash embedder, 2k sample). The UI tests
(`tests/test_ui.py`) use pytest-qt with `QT_QPA_PLATFORM=offscreen`, FakeLLM and HashEmbedder.

## Data and license

This project uses the **OpenSSH** dataset from **LogHub**: <https://github.com/logpai/loghub>
(sample: <https://github.com/logpai/loghub/tree/master/OpenSSH>).
The raw logs are **not** included in this repository; `scripts/download_data.py` fetches them.

Dataset notes:

- The full SSH log contains repeated segments. For example, 119.7.221.129 has 1,518 lines on Jan 3
  (12:07–12:26) and 1,518 lines on Jan 4 (23:38–23:56) that are the same messages in the same order, differing
  only in timestamps, sshd PIDs and source ports; each becomes an incident with 1,079 evidence lines.
  These are **not** de-duplicated on purpose: the project reports exactly what is in the published log, so
  counts on the full log include such repeats.

Citation:

> Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu.
> *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics.*
> IEEE International Symposium on Software Reliability Engineering (ISSRE), 2023.
> <https://arxiv.org/abs/2008.06448>

LogHub license notice (reproduced as required):

```
LICENSE OF LOGHUB

The datasets are freely available for research or academic work, subject to
the following condition: For any usage or distribution of the loghub datasets,
please refer to the loghub repository URL (https://github.com/logpai/loghub)
and cite the following loghub paper where applicable.

Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. Loghub: A Large
Collection of System Log Datasets for AI-driven Log Analytics. In ISSRE, 2023.

The above license notice shall be included in all copies of the datasets.
```

The small files in `tests/fixtures/` are hand-written examples, not LogHub data.

Real logs from real systems are never sent to an AI API.
