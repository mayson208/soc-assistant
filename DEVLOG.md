# DEVLOG

Short notes on what was built and learned at each step. Add 2–3 lines per step.

## Step 0 — Setup (2026-12-20)

- Repo, folder layout, pinned `requirements.txt`, `.gitignore`, `.env.example`.
- `scripts/download_data.py` fetches the LogHub OpenSSH 2k sample (and optionally the full log).
- Learned: Windows Python has no built-in time zone database, so `tzdata` is a dependency.
