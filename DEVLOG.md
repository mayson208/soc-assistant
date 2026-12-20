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
