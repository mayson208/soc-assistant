# DEVLOG

Short notes on what was built and learned at each step. Add 2–3 lines per step.

## Step 0 — Setup (2026-12-20)

- Repo, folder layout, pinned `requirements.txt`, `.gitignore`, `.env.example`.
- `scripts/download_data.py` fetches the LogHub OpenSSH 2k sample (and optionally the full log).
- Learned: Windows Python has no built-in time zone database, so `tzdata` is a dependency.

## Step 1 — Ingest (2026-12-20)

- `parse_syslog`, `parse_csv` and `load_events` turn `.log`/`.csv` files into one event shape in SQLite.
  `python -m soc.ingest <file> --year 2024` loads a file and prints counts per event type.
- 21 pytest cases (CSV, RFC 3164/5424, malformed lines, time zones, bad input, SQLite incl. SQL injection, slow 100k).
- Bug found by a test: `INSERT OR IGNORE` skips *every* constraint failure (e.g. a NULL `raw`), not just
  duplicates, so rows could vanish silently. Fixed with `ON CONFLICT (source_file, line_no) DO NOTHING`.
- Data findings (year set to 2024):

  | event_type          | 2k sample | full log (655,147) |
  |---------------------|----------:|-------------------:|
  | other               | 862       | 287,860            |
  | auth_fail           | 520       | 197,587            |
  | preauth_disconnect  | 504       | 154,924            |
  | invalid_user        | 113       | 14,594             |
  | auth_success        | 1         | 182                |
  | unparsed            | 0         | 0                  |

  The sample has exactly one `Accepted` line (line 956, `Accepted password for fztu`); the full log has 182.
  The full log runs Dec 10 → Jan 7, so the Dec→Jan year rollover matters on real data.
- Known gap: 3 `Disconnecting: Too many authentication failures` lines have no IP in the text. The IP could be
  recovered later by matching the sshd process id (`sshd[24227]`) with earlier lines.

### Step 1 fixes from QA review (2026-12-20)

- Extreme years (`0001-01-01T00:00:00+01:00`) crashed the whole file; now that line becomes `unparsed`.
- CSV fields over 128 KB crashed the parse; the limit is raised (and restored), and broken CSV rows become `unparsed`.
- Re-loading a rotated file with the same name dropped its new lines silently. `raw_hash` is now part of
  the duplicate key, and skipped rows are logged. Old databases must be deleted and reloaded.
- `source_file` no longer stores the absolute path (it contained the Windows user name).
- CSV `raw` is kept exactly as written; a user named "none" is no longer turned into NULL.

## Step 2 — Detection rules (2026-12-20)

- 7 rules in `soc/detect/`, thresholds in one config dict, alerts saved to an `alerts` table with evidence line numbers.
- One sliding-window helper (`burst_windows`) handles "N events" and "N different values" rules, and merges
  overlapping windows so a 10-minute attack gives one alert, not dozens.
- Rule 3 (success after failures) fires **0 times** on both the sample and the full log. Checked by hand with SQL:
  the most failures any IP had in the 10 minutes before a successful login is 4 (`curi` from 123.255.103.142).
  The single success in the sample (line 956, `fztu`) has no failures from its IP at all.
- No root login ever succeeds in this data, so rule 5 only produces the "failed root logins" variant.
- Known gap: `message repeated 5 times: [ Failed password ...]` counts as one failure, not five.

## Step 3 — Correlation, plus step 2 rule changes (2026-12-20)

- `soc/correlate/` groups alerts into incidents: same `src_ip` (or same user for rule 6), starting within
  24 h of the incident's first alert (configurable). Saved to an `incidents` table; `python -m soc.correlate <db>`.
- Severity score is a documented simple formula (max alert points + 1 per extra rule, capped at 9), with
  rule 3 or rule 5a forcing **critical**. Settings in `soc/correlate/config.py`.
- Rule changes from sec-analyst: `repeat_count` for "message repeated N times" (count rules add it up),
  rule 3 second branch (success from an IP that fired rule 1/2/4 in the prior 24 h), rule 5 split into
  5a (root success, critical) and 5b (5+ failed root logins, low), rule 7 is T1595 and also counts
  "Read from socket failed: Connection reset by peer [preauth]", one alert spans at most 60 min.
- IP-less lines get the IP of the same `sshd[PID]` from at most 10 min earlier: 266 lines in the sample,
  111,857 in the full log. "Disconnecting: Too many authentication failures" lines are now tied to an IP,
  so they count toward rule 7 (they are still `preauth_disconnect`, not brute-force evidence).
- QA fixes: alerts and incidents cite `event_id` + `source_file` + `line_no` (no bare line numbers),
  window edges pinned by tests, same-second ties in rule 3 broken on line order, root successes merged per IP.
- Results (year 2024): 2k sample 28 alerts → 10 incidents (3 high, 3 medium, 4 low). Full log 2,707
  alerts → 712 incidents (1 critical, 151 high, 254 medium, 306 low).
- Rule 3 now fires once on the full log, only because of `repeat_count`: `curi` from 123.255.103.142 had
  5 failures (counting a "repeated 2 times" line) before logging in. Before, it was 4. Branch (b) fires 0 times:
  no IP that logs in successfully ever fired rule 1, 2 or 4.
- Design choice: rule-6 incidents are not chained into IP incidents. Chaining would let `root` (attacked by
  hundreds of IPs) merge most of the full log into a few giant incidents.
- Bug avoided: re-running detection replaces alerts with new ids, which would leave incidents pointing at
  the wrong alerts. `save_alerts` now deletes incidents too.

### Step 3 review changes from sec-analyst and QA (2026-12-20)

- New event type `max_auth_exceeded` for "Disconnecting: Too many authentication failures" (37,298 lines in the
  full log). No rule counts it (no double counting); correlation attaches it to the IP's incident as evidence
  (36,767 attached on the full log). Rule 7 dropped from 553 to **350** alerts.
- Rule 5b now also needs 2+ different sshd PIDs, so one client using up its tries in a single connection is
  not an alert (full log 814 → 497). This removed almost all of the 306 "failed root logins only" incidents;
  the 11 left are flagged `noise = 1`.
- Score: rules 5b and 7 are context (no rule bonus), bonus capped at +2, +1 volume bump for 1,000+ attempts or
  50+ users (47 incidents on the full log), rule 3a is high (8), only 5a and 3b are critical.
  Brute force alone now tops out at medium.
- Rule 3 alerts store `n_fail` and `first_seen_user_ip`. The curi hit is n_fail 5 (attempt_count 6 includes the
  success line) and first_seen_user_ip 1.
- Rule-6 user incidents list overlapping IP incidents in `related_incidents` (23 of 26 have at least one).
- `incident_key` (sha1 of group_key + start_time) is stable across re-runs; ids are not. Summaries key on it.
- Results: 2k sample 26 alerts → 8 incidents (6 medium, 2 low/noise). Full log 2,187 alerts → 417 incidents
  (0 critical, 17 high, 389 medium, 11 low).

## Step 4 — AI incident summaries (2026-12-20)

- `soc/llm/`: a one-method client interface (`summarize(prompt, system) -> text`), Anthropic + Fake backends,
  prompts with `[E<event_id>] file:line raw` evidence, strict-JSON validation, a `summaries` table, and
  `python -m soc.llm <db> [--incident N] [--limit N] [--dry-run]`.
- Prompt-injection defence: log text sits inside `<untrusted_log_data>` delimiters, a fake closing tag in a log
  line is defused, and the system prompt says log text is data. The real safety net is code: an answer that
  cites any event not shown for that incident is rejected, so an "obey the log line" answer cannot be saved.
- Citations are checked against the lines *shown* to the model, not all of the incident's evidence: the model
  cannot have read an omitted line, so citing one would be a guess.
- Evidence is capped at 40 lines; the biggest full-log incident has 34,680. Successful logins are always kept.
- Summaries are keyed on `incident_key` (ids change on every correlate run) and carry an evidence hash so a
  changed incident gets a fresh summary. Noise incidents are skipped.
- Security logs can trip a model's safety classifier, so the Anthropic backend turns on server-side fallbacks
  and treats a refusal as a failed attempt (retried once, then `invalid`).
- No real API call has been made yet (needs Rachel's approval). Tests use FakeLLM only.

### Step 4 changes from the sec-analyst prompt review (2026-12-20)

- The model now gets totals instead of a sample to count from: `attempt_count`, `duration_minutes`,
  `distinct_source_ips` / `distinct_users`, a per-rule rollup with the peak attempts per 5 minutes, and a
  header saying how many failed attempts the shown lines cover (#319: 139 of 42,991).
- Successful logins are shown with the 3 lines before them and their session opened/closed lines, even when
  those are not alert evidence. For `curi` (#179) that adds the session closed line 2.5 hours later, and the
  `user_baseline` shows curi logged in 63 times from 10 IPs, which supports "real user mistyping".
- The answer is now structured for an analyst: outcome, ATT&CK techniques, containment / investigation /
  hardening with priorities, a false-positive check, confidence and data gaps.
- New checks: outcome must match the metadata, techniques must be the incident's MITRE ids, containment "now"
  only after a success or at high severity, and no IP or user name that is not in the data.
- Lesson: the user-name check first flagged ordinary words ("same user every time"). It now checks quoted
  names always and unquoted words only when they look like user names (digits, `_`, `.`, `@`, `-`). The prompt
  asks the model to quote user names, so a made-up name is still caught.
- Scoring: +2 volume bump at 10,000+ failed attempts. 12 full-log incidents gain a point; no severity changes.
- Prompt sizes (characters, system + user): #179 about 8,900, #319 about 14,200.

## Step 5 — RAG log search (2026-12-20)

- `soc/rag/`: chunks (per sshd session, per IP time window, plus a catch-all for lines with no PID or IP) that
  keep their event ids; local sentence-transformers embeddings (all-MiniLM-L6-v2, CPU); a numpy vector file next
  to the db; `python -m soc.rag index <db>` and `python -m soc.rag ask <db> "question" [--dry-run]`.
- Exact lookups beat embeddings: an IP, user, date or event type in the question becomes a SQL filter, and code
  computes exact facts (counts, first/last seen, successful logins) so the model never counts. Embeddings only
  rank the chunks that pass the filters, or search everything when the question has no filters.
- IPs and numbers are left out of the embedded text: 177k chunks on the full log share 5,658 distinct texts, so
  embedding takes 42 s instead of many minutes, and FAISS is not needed.
- User names in questions are tricky: attackers tried names like `a`, `me`, `be` and `user`, so unquoted English
  words are ignored and only names that exist in the logs count; quote a name to force it.
- Answers reuse step 4's client, delimiters, JSON checks and one retry; citations must be shown lines and shown
  incidents. The validator helpers in `soc/llm/validate.py` are now shared.
- No real API call has been made (needs Rachel's approval). Tests use HashEmbedder and FakeLLM only.
