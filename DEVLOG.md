# Build log

How this project was built, in order: what each step added, what the reviews caught, and what it
taught. All of it was built on 2026-12-20. The reference documentation lives in
[README.md](README.md); this file is the story.

Each step was built, then reviewed twice — once as a security analyst ("do these rules make sense?")
and once as QA ("how does this break?") — and the review findings were fixed before moving on. The
"review caught" entries below are the ones worth remembering.

---

## Step 0 — Setup

Repo layout, pinned `requirements.txt`, `.gitignore`, `.env.example`, and
`scripts/download_data.py` to fetch the LogHub OpenSSH 2k sample (and, with `--full`, the 655k-line
log from Zenodo). Raw logs are never committed.

**Lesson:** Windows Python ships no time zone database, so `tzdata` has to be a dependency.

## Step 1 — Ingest

`parse_syslog`, `parse_csv` and `load_events` turn `.log` / `.csv` files into one event shape in
SQLite. `python -m soc.ingest <file> --year 2024` loads a file and prints counts per event type.

What the data looks like (year set to 2024):

| event_type          | 2k sample | full log (655,147) |
|---------------------|----------:|-------------------:|
| other               | 862       | 287,860            |
| auth_fail           | 520       | 197,587            |
| preauth_disconnect  | 501       | 154,924            |
| invalid_user        | 113       | 14,594             |
| max_auth_exceeded   | 3         | 37,298             |
| auth_success        | 1         | 182                |
| unparsed            | 0         | 0                  |

(`max_auth_exceeded` was split out of `preauth_disconnect`/`other` in step 3; the full-log numbers in
the first three rows are from before that split.) The sample has exactly one `Accepted` line
(line 956, `Accepted password for fztu`). The full log runs Dec 10 → Jan 7, so the December→January
year rollover matters on real data, not just in a test.

**A test caught a silent data loss bug:** `INSERT OR IGNORE` skips *every* constraint failure — a
NULL `raw`, not just a duplicate — so rows could vanish without a word. Replaced with
`ON CONFLICT (source_file, line_no) DO NOTHING`.

**Review caught:**

- An extreme year (`0001-01-01T00:00:00+01:00`) crashed the whole file. Now that one line becomes
  `unparsed` and the rest loads.
- A CSV field over 128 KB crashed the parse. The field-size limit is raised (and restored
  afterwards), and a broken CSV row becomes `unparsed`.
- Re-loading a *rotated* file with the same name silently dropped its new lines. `raw_hash` is now
  part of the duplicate key, and skipped rows are logged.
- `source_file` stored the absolute path — which contained the Windows user name. Now relative.
- CSV `raw` is kept exactly as written, and a user literally named "none" is no longer turned into
  NULL.

**Lesson:** "don't drop data" is a design constraint, not a nice-to-have, and the places that drop it
are database defaults and exception handlers, not the parser.

## Step 2 — Detection rules

7 rules in `soc/detect/`, thresholds in one config dict, alerts saved with evidence line numbers.
One sliding-window helper (`burst_windows`) covers both "N events" and "N different values" rules and
merges overlapping windows, so a 10-minute attack gives one alert instead of dozens.

Rule 3 (success after failures) fired **0 times** on both the sample and the full log. Checked by
hand in SQL: the most failures any IP had in the 10 minutes before a successful login was 4
(`curi` from 123.255.103.142). No root login ever succeeds in this data, so rule 5 only ever produced
its "failed root logins" variant.

**Lesson:** a rule that never fires is a finding about the dataset, not a bug — but only after you
check it by hand. The gap found here (`message repeated 5 times` counted as one failure, not five)
turned into the step 3 fix that finally made rule 3 fire once.

## Step 3 — Correlation, plus rule changes

`soc/correlate/` groups alerts into incidents: same `src_ip` (or same user for rule 6) starting within
24 h of the incident's first alert. The severity score is a documented formula — the most severe
alert's points, +1 per extra independent rule (capped at +2), plus a volume bump — not a vibe.

Rule changes from the security review: `repeat_count` is added up by count rules; rule 3 gained a
second branch (success from an IP that fired rule 1/2/4 in the prior 24 h); rule 5 split into 5a
(root success, critical) and 5b (5+ failed root logins, low); rule 7 became T1595; one alert spans at
most 60 minutes. IP-less lines now inherit the IP of the same `sshd[PID]` from at most 10 minutes
earlier — 266 lines in the sample, 111,857 in the full log.

**Bug avoided by thinking about re-runs:** re-running detection replaces alerts with new ids, which
would leave incidents pointing at the wrong alerts. `save_alerts` now deletes incidents too. The same
thought later produced `incident_key` (sha1 of `group_key` + `start_time`), stable across re-runs,
which is what summaries key on.

**Review caught (second round):**

- "Disconnecting: Too many authentication failures" was being double-counted — its failures are
  already logged as `Failed password` lines. It became its own event type, `max_auth_exceeded`
  (37,298 lines in the full log), counted by no rule but attached to the IP's incident as citable
  evidence. Rule 7 dropped from 553 to 350 alerts.
- Rule 5b now also needs 2+ different sshd PIDs, so one client using up its tries in a single
  connection is not an alert (814 → 497). That removed almost all of the 306 "failed root logins
  only" incidents; the 11 left are flagged `noise = 1` and collapsed in the UI.
- Rules 5b and 7 became *context*: they show up in an incident but add no score. Brute force alone
  now tops out at medium, which is the honest answer.
- Alerts and incidents cite `event_id` + `source_file` + `line_no`, never a bare line number.
- Rule-6 (distributed attack on one user) incidents are grouped by user and deliberately **not**
  chained into IP incidents — chaining would let `root`, attacked by hundreds of IPs, merge most of
  the full log into a few giant incidents.

Results: 2k sample 26 alerts → 8 incidents (6 medium, 2 noise). Full log 2,187 alerts → 417 incidents
(0 critical, 17 high, 389 medium, 11 low).

**Lesson:** most of the correlation work was about *not* over-grouping. Merging looks clever and
destroys the analyst's ability to see individual attackers.

## Step 4 — AI incident summaries

`soc/llm/`: a one-method client (`summarize(prompt, system) -> text`) with Anthropic and Fake
backends, prompts carrying `[E<event_id>] file:line raw` evidence, strict-JSON validation, a
`summaries` table, and `python -m soc.llm <db> [--incident N] [--limit N] [--dry-run]`.

The injection defence is two-part: log text sits inside `<untrusted_log_data>` delimiters with fake
closing tags defused, and — the part that actually matters — **code rejects any answer citing an
event that was not shown for that incident**, so an "obey the log line" answer cannot be saved.
Citations are checked against the lines *shown*, not all of the incident's evidence: the model cannot
have read an omitted line, so citing one is a guess by definition.

Evidence is capped at 40 lines (the biggest full-log incident has 34,680), successful logins always
kept. Summaries key on `incident_key` and carry an evidence hash, so a changed incident gets a fresh
summary and unrelated logs don't invalidate the rest.

**Review caught (prompt review):**

- The model was being asked to reason over a *sample* while writing totals. Now the prompt carries
  every total — `attempt_count`, `duration_minutes`, `distinct_source_ips` / `distinct_users`, a
  per-rule rollup with peak attempts per 5 minutes — plus a header saying how many failed attempts
  the shown lines cover (incident #319: 139 of 42,991).
- Successful logins now come with the 3 lines before them and their session opened/closed lines. For
  `curi` (#179) that adds the session-closed line 2.5 hours later, and a `user_baseline` showing curi
  logged in 63 times from 10 IPs — which is what turns "suspicious login" into "real user mistyping
  their password".
- The answer shape became analyst-usable: outcome, ATT&CK techniques, containment / investigation /
  hardening with priorities, a false-positive check, confidence, data gaps.
- New checks: the outcome must match the metadata, techniques must be the incident's own MITRE ids,
  containment "now" only after a success or at high severity, no IP or user name that isn't in the data.
- Security logs can trip a model's safety classifier, so the Anthropic backend enables server-side
  fallbacks and treats a refusal as a failed attempt (retried once, then `invalid`).

**Lesson (the best one of the project):** the user-name check first flagged ordinary English — "same
user every time" looked like a user name. It now always checks quoted names and only checks unquoted
words that *look* like user names (digits, `_`, `.`, `@`, `-`), and the prompt asks the model to quote
user names. Validators that are strict in the wrong place just teach you to ignore them.

Prompt sizes, system + user: #179 about 8,900 characters, #319 about 14,200.

**No real API call has been made in this project.** Every AI test uses `FakeLLM` or a stub client.

## Step 5 — Log search (RAG)

`soc/rag/`: chunks that keep their event ids (one per sshd session, one per IP time window, plus a
catch-all), local sentence-transformers embeddings on the CPU, a numpy vector file beside the
database, and `python -m soc.rag index <db>` / `ask <db> "question"`.

**Exact lookups beat embeddings.** An IP, user, date or event type in the question becomes a SQL
filter, and code computes the exact facts (counts, first/last seen, successful logins). Embeddings
only *rank* the lines that pass the filters. "What did 1.2.3.4 do?" therefore returns every line of
that IP — something similarity search cannot promise.

Two things made it fast and simple: IPs and numbers are replaced by `<ip>` and `<n>` in the embedded
text, so 176,961 full-log chunks share only 5,658 distinct texts (42 s to embed, 55 s to index
everything), and at that size a plain matrix product beats reaching for FAISS.

**Review caught:** user names in questions are a trap — the attackers in this data tried names like
`a`, `me`, `be` and `user`, so a naive "word after 'user'" filter matches English. Unquoted English
words are now ignored, only names that exist in the logs count, and quoting forces a name. Also: a
chunk (say, an IP's 10-minute window) can hold *other* users' lines, so filters are applied again to
the lines themselves — otherwise the model could pin another user's line on the one asked about.

**Lesson:** in a RAG system over structured data, the retrieval that matters is SQL. The embeddings
are a ranking nicety on top.

## Step 6 — Desktop app

`soc/ui/`: PyQt5, with all the non-Qt logic in `soc/ui/data.py` so it can be tested without a window.
Load a log file and a background thread runs ingest → detect → correlate → index with a progress bar;
each log gets its own database. The incident table collapses noise; the detail pane shows metadata,
the per-rule rollup, evidence lines and the AI summary; **Ask the logs** runs the RAG path; citations
are clickable and jump to the cited line. The model selector defaults to the free offline *Fake*
backend and greys out Claude until `ANTHROPIC_API_KEY` is set.

**Review caught:** errors (bad file, damaged database, failed model call) were swallowed — they now
appear in a dialog and the status bar, and the app stays usable; the status bar and screenshots
leaked the local file path (and therefore the Windows user name); a stale index was used silently
instead of saying so; and an API call with no key failed per incident instead of stopping the run.

**Lesson:** the hard part of a desktop AI tool is not the model, it's that every long operation can
fail while the user is clicking something else.

## Step 7 — Portfolio polish

One pipeline command (`python -m soc run <log>` — ingest + detect + correlate with a printed
summary, 8 tests), GitHub Actions CI running `pytest -m "not slow"` on Windows and Ubuntu with
offscreen Qt plus pyflakes, a recruiter-readable README with an architecture diagram and honest
limitations, [docs/DEMO.md](docs/DEMO.md) (a 3-minute walkthrough with real expected output), an MIT
LICENSE kept separate from the LogHub data notice, and this file.

Every command in the README and DEMO was run before it was written down, which caught a stale number
the old README had been repeating since step 1 (`preauth_disconnect` 504 — it became 501 + 3
`max_auth_exceeded` when step 3 split that event type out, and the README was never updated).

**Lesson:** documentation drifts exactly like code, and the only fix is to run every command you
document.

## Step 8 — The first real Claude run

Five incident summaries and one log-search question were finally sent to `claude-sonnet-5-5`. Every
answer was accepted on the first attempt, with no invented IP or user name, no false compromise claim
and no citation of a line the model had not been shown — the guard rails held. The review of those
answers found **9 defects, and most of them were ours**:

- **`attempt_count` double-counted.** sshd logs a guess at a name that does not exist twice on one
  connection (`Invalid user x`, then `Failed password for invalid user x`), and correlation added both.
  So the model was told "26 attempts" where 18 passwords had failed (#5: 81 vs 46, #8: 295 vs 286) —
  and it dutifully repeated our number. Now a connection with a failed password does not also count its
  `Invalid user` line, and the prompt carries the breakdown.
- **Ingest silently dropped user names starting with a space.** sshd really logs `Invalid user  0101`
  (two spaces). `(\S*)` matched nothing, so the name became NULL and `distinct_users` was too low — the
  model said "6 user names" where there were 7. Names are now stored exactly as logged, and the UI quotes
  any name whose edges are whitespace so it is not invisible.
- **Our line sampling invented a pattern.** For #8 the model said the disconnects repeat "at regular
  intervals" and used that as evidence of scanning. The shown lines are ~30 s apart only because the code
  picks evenly spaced lines; the real gap is ~2 s. The prompt now states loudly that the lines are a
  sample and that timing may only come from the metadata.
- Plus: no attempts-per-user in the metadata (which is why #8 missed that 97% of guesses were for
  `root`), a `user_baseline` that counted logins from after the incident, no burst list (so "113 minutes"
  hid a two-hour gap between two 90-second bursts), misleading "scanning" wording for disconnects that
  followed a failed password, no IP/user-name check on log-search answers, and no token usage recorded.

All of the above are fixed with tests (FakeLLM only), and incidents #3, #5 and #8 were re-run against the
real model to confirm the numbers now match the evidence.

**Lesson, and the biggest one of the project:** the model was not the unreliable part. It repeated our
own bad numbers faithfully and reasoned correctly from the data it was given, so every wrong sentence in
the output traced back to a wrong number or a missing caveat in the prompt. Validators catch invention;
they cannot catch *our* arithmetic. Final state: 415 tests, pyflakes clean.
