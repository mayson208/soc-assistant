# AI SOC Analyst Assistant

A desktop app that reads security logs, finds attacks with clear rule-based checks,
groups related alerts into incidents, and explains them in plain English with an AI model.
Every conclusion cites the exact log lines behind it.

**Design rule:** rules find the attacks; the AI only explains them.

> Status: steps 0–2 done (setup, ingest, detection). Correlation, AI summaries, RAG and the PyQt5 UI come next.

## Quick start

Needs Python 3.12 or newer.

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows (use source .venv/bin/activate on macOS/Linux)
pip install -r requirements.txt

python scripts/download_data.py   # fetches the LogHub OpenSSH 2k sample into data/samples/
python -m soc.ingest data/samples/OpenSSH_2k.log --year 2024 --db data/soc.db
python -m soc.detect data/soc.db  # run the 7 detection rules, save alerts
```

On the 2k sample this prints: other 862, auth_fail 520, preauth_disconnect 504, invalid_user 113,
auth_success 1, and 0 unparsed lines.

Add `--full` to `download_data.py` to also fetch the full 655k-line OpenSSH log (~70 MB) from Zenodo.

## Running tests

```bash
pytest                 # everything, including the slow 100k-line test
pytest -m "not slow"   # skip the slow test
```

Tests never touch the network or a real AI API.

## Project layout

```
soc-assistant/
├── data/samples/          # downloaded logs (gitignored, never committed)
├── scripts/download_data.py
├── soc/
│   ├── ingest/            # read .log / .csv files into one common event shape
│   ├── detect/            # detection rules (step 2)
│   ├── correlate/         # group alerts into incidents (step 3)
│   ├── rag/               # log search (step 5)
│   ├── llm/               # AI client and prompts (step 4)
│   ├── ui/                # PyQt5 windows (step 6)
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
| `event_type`  | `auth_fail`, `auth_success`, `invalid_user`, `preauth_disconnect`, `other`, or `unparsed` |
| `raw`         | The original log text, unchanged |
| `line_no`     | Physical line in the file where the entry starts (1-based) |
| `source_file` | Path relative to `data/` (e.g. `samples/OpenSSH_2k.log`), or just the file name for files elsewhere |
| `raw_hash`    | Short SHA-256 of `raw`, part of the duplicate check |

Ingest rules:

- Lines that cannot be read are stored with `event_type = 'unparsed'`, never dropped.
- Times with no time zone are treated as UTC (configurable with `default_tz`).
- Classic syslog has no year, so you pass one in; a jump from December back to January adds a year.
- Loading the same file twice does not create duplicates (unique on `source_file, line_no, raw_hash`).
  A rotated or rewritten file with the same name still gets its new lines stored, and skipped rows are reported.
- Missing values are stored as SQL `NULL`, never the text `"nan"`.
- All SQL is parameterized; each file loads in a single transaction.

## Detection rules

`python -m soc.detect <db>` runs 7 rules (plain Python and Pandas, no AI) and replaces the `alerts` table.
Thresholds live in one dict in `soc/detect/config.py`. Overlapping windows for the same IP or user merge
into one alert. Each alert stores the rule, MITRE ATT&CK id, severity, `src_ip`/`user`, window start/end,
and the evidence `line_nos` (plus `event_ids`, which are unique across files).

| # | Rule | Fires when | MITRE | Severity |
|---|------|------------|-------|----------|
| 1 | `ssh_brute_force` | One IP fails 10+ logins in 5 min | T1110.001 | medium |
| 2 | `password_spraying` | One IP fails against 5+ different users in 10 min | T1110.003 | medium |
| 3 | `success_after_failures` | A login succeeds from an IP with 5+ failures in the 10 min before | T1110, T1078 | high |
| 4 | `invalid_user_enumeration` | One IP tries 5+ different non-existent users in 10 min | T1110.001 | medium |
| 5 | `root_login_attempt` | 3+ failed root logins from one IP in 10 min / any root success | T1110.001 / T1078.003 | medium / high |
| 6 | `distributed_attack_on_user` | 5+ different IPs fail against one user in 30 min | T1110.001 | medium |
| 7 | `preauth_disconnect_flood` | One IP drops 20+ connections before login in 5 min | T1046 (unconfirmed) | low |

Alerts per rule (year 2024):

| Rule | 2k sample | Full log |
|------|----------:|---------:|
| 1 ssh_brute_force | 7 | 502 |
| 2 password_spraying | 5 | 295 |
| 3 success_after_failures | 0 | 0 |
| 4 invalid_user_enumeration | 5 | 271 |
| 5 root_login_attempt | 6 | 513 |
| 6 distributed_attack_on_user | 0 | 60 |
| 7 preauth_disconnect_flood | 4 | 283 |
| **Total** | **27** | **1,924** |

## Data and license

This project uses the **OpenSSH** dataset from **LogHub**: <https://github.com/logpai/loghub>
(sample: <https://github.com/logpai/loghub/tree/master/OpenSSH>).
The raw logs are **not** included in this repository; `scripts/download_data.py` fetches them.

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
