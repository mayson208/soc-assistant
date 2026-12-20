"""The starter detection rules (1, 2, 3, 4, 5a, 5b, 6, 7). Plain Python and Pandas, no AI.

Every rule takes the events DataFrame (see alerts.events_frame) and its
settings from RULES_CONFIG, and returns a list of Alerts. Each alert keeps
the evidence lines (event id, file and line number) that triggered it.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

import numpy as np
import pandas as pd

from soc.detect.alerts import Alert, make_alert
from soc.detect.config import MAX_ALERT_MINUTES, RULE_NUMBERS, RULES_CONFIG
from soc.detect.windows import ORDER, Interval, burst_windows, chunk_by_span, merge_intervals


# ---------- small helpers ----------

def _only_value(rows: pd.DataFrame, column: str) -> str | None:
    """The column's value if every row has the same one, else None."""
    values = rows[column].dropna().unique()
    return str(values[0]) if len(values) == 1 else None


def _span(rows: pd.DataFrame) -> str:
    """How long the evidence lasted, as readable text ('45 s', '4 min')."""
    seconds = rows["t"].max() - rows["t"].min()
    return f"{seconds:.0f} s" if seconds < 120 else f"{seconds / 60:.0f} min"


def _attempts(rows: pd.DataFrame) -> int:
    """How many events the rows stand for ("message repeated 5 times" counts 5)."""
    return int(rows["repeat_count"].sum())


def _cap(cfg: dict) -> float:
    """The longest one alert may last, in minutes."""
    return cfg.get("max_alert_minutes", MAX_ALERT_MINUTES)


def _seconds(timestamp: str) -> float:
    """ISO 8601 text -> seconds since 1970."""
    return datetime.fromisoformat(timestamp).timestamp()


def _burst_rule(df: pd.DataFrame, rule: str, cfg: dict, event_type: str, key: str,
                distinct: str | None, describe: Callable[[str, pd.DataFrame], str],
                only_user: str | None = None) -> list[Alert]:
    """Shared logic for 'N events (or N different values) per key in a window' rules.

    key       - column to group by (src_ip or user)
    distinct  - count different values of this column; if None, count events
                (adding up repeat_count)
    only_user - keep only events for this user name (used for root)
    """
    events = df[(df["event_type"] == event_type) & df[key].notna()]
    if distinct:
        events = events[events[distinct].notna()]
    if only_user is not None:
        events = events[events["user"] == only_user]

    alerts = []
    for key_value, group in events.groupby(key):
        # Rule 5b also needs 2+ different sshd PIDs. Skipped if no row knows its PID (e.g. CSV input).
        also = None
        if cfg.get("min_distinct_pids") and group["pid"].notna().any():
            also = ("pid", cfg["min_distinct_pids"])
        for rows in burst_windows(group, cfg["window_minutes"], cfg["threshold"], distinct,
                                  weight=None if distinct else "repeat_count",
                                  max_span_minutes=_cap(cfg), also_distinct=also):
            alerts.append(make_alert(
                rule, cfg["mitre"], cfg["severity"], rows,
                src_ip=key_value if key == "src_ip" else _only_value(rows, "src_ip"),
                user=key_value if key == "user" else _only_value(rows, "user"),
                description=describe(key_value, rows),
            ))
    return alerts


# ---------- the rules ----------

def ssh_brute_force(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 1: one IP fails 10+ logins in 5 min."""
    return _burst_rule(
        df, "ssh_brute_force", cfg, "auth_fail", key="src_ip", distinct=None,
        describe=lambda ip, rows: f"{_attempts(rows)} failed logins from {ip} in {_span(rows)}",
    )


def password_spraying(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 2: one IP fails against 5+ different users in 10 min."""
    return _burst_rule(
        df, "password_spraying", cfg, "auth_fail", key="src_ip", distinct="user",
        describe=lambda ip, rows: (f"{ip} failed logins for {rows['user'].nunique()} different users "
                                   f"in {_span(rows)}"),
    )


def success_after_failures(df: pd.DataFrame, cfg: dict,
                           prior_alerts: list[Alert] | None = None) -> list[Alert]:
    """Rule 3: a login succeeds from a suspicious IP. Two ways to fire:

    (a) the IP had 5+ failed logins in the 10 min before the success, or
    (b) the IP fired rule 1, 2 or 4 (``prior_alerts``) in the 24 h before it.

    A failure in the same second as the success only counts as "before" if it
    is earlier in the same file. A success used by (a) is not reported again by (b).
    """
    fails = df[(df["event_type"] == "auth_fail") & df["src_ip"].notna()].sort_values(ORDER)
    successes = df[(df["event_type"] == "auth_success") & df["src_ip"].notna()]
    alerts, covered = _recent_failures_branch(df, fails, successes, cfg)
    alerts += _prior_alerts_branch(df, fails, successes.drop(index=list(set(covered))), cfg,
                                   prior_alerts or [])
    for alert in alerts:
        alert.first_seen_user_ip = _first_seen_user_ip(successes, alert)
    return alerts


def _first_seen_user_ip(successes: pd.DataFrame, alert: Alert) -> bool:
    """True if the alert's user had never logged in from the alert's IP before this alert.

    "Before" means an earlier time, or the same second but an earlier line of the same file.
    """
    first = successes[successes["id"].isin(alert.event_ids)].sort_values(ORDER).iloc[0]
    same_pair = successes[(successes["src_ip"] == first["src_ip"]) & (successes["user"] == first["user"])]
    earlier = (same_pair["t"] < first["t"]) | (
        (same_pair["t"] == first["t"]) & (same_pair["source_file"] == first["source_file"])
        & (same_pair["line_no"] < first["line_no"]))
    return not earlier.any()


def _recent_failures_branch(df: pd.DataFrame, fails: pd.DataFrame, successes: pd.DataFrame,
                            cfg: dict) -> tuple[list[Alert], list]:
    """Rule 3a. Returns the alerts and the success rows they used."""
    limit = cfg["window_minutes"] * 60
    fails_by_ip = {ip: group for ip, group in fails.groupby("src_ip")}
    alerts: list[Alert] = []
    covered: list = []
    for ip, wins in successes.groupby("src_ip"):
        ip_fails = fails_by_ip.get(ip)
        if ip_fails is None:
            continue
        times = ip_fails["t"].to_numpy()
        intervals: list[Interval] = []
        for label, win in wins.iterrows():
            # Failures from (success - 10 min) up to the success, both ends included.
            first = np.searchsorted(times, win["t"] - limit, side="left")
            last = np.searchsorted(times, win["t"], side="right")
            before = ip_fails.iloc[first:last]
            same_second = before["t"] == win["t"]
            earlier_line = (before["source_file"] == win["source_file"]) & (before["line_no"] < win["line_no"])
            before = before[~same_second | earlier_line]
            if _attempts(before) >= cfg["threshold"]:
                intervals.append((before["t"].min(), win["t"], list(before.index) + [label]))

        for _, _, labels in merge_intervals(intervals, _cap(cfg)):
            rows = df.loc[labels]
            winners = rows[rows["event_type"] == "auth_success"]
            covered.extend(winners.index)
            n_fails = _attempts(rows[rows["event_type"] == "auth_fail"])
            user = _only_value(winners, "user")
            alert = make_alert(
                "success_after_failures", cfg["mitre"], cfg["severity"], rows,
                src_ip=ip, user=user,
                description=(f"Login succeeded for {user or 'a user'} from {ip} after {n_fails} "
                             f"failed logins in the previous {cfg['window_minutes']} min"),
            )
            alert.n_fail = n_fails
            alerts.append(alert)
    return alerts, covered


def _prior_alerts_branch(df: pd.DataFrame, fails: pd.DataFrame, successes: pd.DataFrame, cfg: dict,
                         prior_alerts: list[Alert]) -> list[Alert]:
    """Rule 3b: a success from an IP that fired rule 1, 2 or 4 in the previous 24 h.

    Severity is ``prior_alert_severity`` (critical): a known attacker logged in.
    n_fail counts the IP's failed logins in the 24 h before the first success.
    """
    lookback = cfg["prior_alert_hours"] * 3600
    # IP -> [(alert start, alert end, rule)]
    flagged: dict[str, list[tuple[float, float, str]]] = {}
    for alert in prior_alerts:
        if alert.rule in cfg["prior_alert_rules"] and alert.src_ip:
            flagged.setdefault(alert.src_ip, []).append(
                (_seconds(alert.window_start), _seconds(alert.window_end), alert.rule))

    def rules_before(ip: str, t: float) -> set[str]:
        """Rules this IP fired that were active in the 24 h up to time t."""
        return {rule for start, end, rule in flagged[ip] if start <= t and end >= t - lookback}

    alerts: list[Alert] = []
    for ip, wins in successes.groupby("src_ip"):
        if ip not in flagged:
            continue
        hits = wins[[bool(rules_before(ip, t)) for t in wins["t"]]]
        for rows in chunk_by_span(hits, _cap(cfg)):
            fired = set().union(*(rules_before(ip, t) for t in rows["t"]))
            names = ", ".join(f"rule {RULE_NUMBERS.get(r, '?')} ({r})"
                              for r in sorted(fired, key=lambda r: RULE_NUMBERS.get(r, r)))
            user = _only_value(rows, "user")
            alert = make_alert(
                "success_after_failures", cfg["mitre"], cfg["prior_alert_severity"], rows,
                src_ip=ip, user=user,
                description=(f"Login succeeded for {user or 'a user'} from {ip}, which fired {names} "
                             f"in the previous {cfg['prior_alert_hours']} h"),
            )
            first_t = rows["t"].min()
            ip_fails = fails[(fails["src_ip"] == ip) & (fails["t"] >= first_t - lookback)
                             & (fails["t"] <= first_t)]
            alert.n_fail = _attempts(ip_fails)
            alerts.append(alert)
    return alerts


def invalid_user_enumeration(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 4: one IP tries 5+ different non-existent user names in 10 min."""
    return _burst_rule(
        df, "invalid_user_enumeration", cfg, "invalid_user", key="src_ip", distinct="user",
        describe=lambda ip, rows: (f"{ip} tried {rows['user'].nunique()} non-existent user names "
                                   f"in {_span(rows)}"),
    )


def root_login_success(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 5a: any successful root login. One alert per IP per MAX_ALERT_MINUTES."""
    wins = df[(df["event_type"] == "auth_success") & (df["user"] == "root")]
    alerts = []
    for ip, group in wins.groupby("src_ip", dropna=False):
        ip = None if pd.isna(ip) else ip
        for rows in chunk_by_span(group, _cap(cfg)):
            count = len(rows)
            alerts.append(make_alert(
                "root_login_success", cfg["mitre"], cfg["severity"], rows, src_ip=ip, user="root",
                description=(f"{count} successful root login{'s' if count != 1 else ''} "
                             f"from {ip or 'an unknown IP'}"),
            ))
    return alerts


def root_login_attempt(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 5b: one IP fails 5+ root logins in 10 min."""
    return _burst_rule(
        df, "root_login_attempt", cfg, "auth_fail", key="src_ip", distinct=None, only_user="root",
        describe=lambda ip, rows: f"{_attempts(rows)} failed root logins from {ip} in {_span(rows)}",
    )


def distributed_attack_on_user(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 6: 5+ different IPs fail against one user in 30 min."""
    return _burst_rule(
        df, "distributed_attack_on_user", cfg, "auth_fail", key="user", distinct="src_ip",
        describe=lambda user, rows: (f"{rows['src_ip'].nunique()} different IPs failed logins for "
                                     f"{user} in {_span(rows)}"),
    )


def preauth_disconnect_flood(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 7: one IP drops 20+ connections before login in 5 min."""
    return _burst_rule(
        df, "preauth_disconnect_flood", cfg, "preauth_disconnect", key="src_ip", distinct=None,
        describe=lambda ip, rows: f"{_attempts(rows)} pre-login disconnects from {ip} in {_span(rows)}",
    )


# Rule name -> function, in rule-number order (see RULE_NUMBERS).
RULES: dict[str, Callable[..., list[Alert]]] = {
    "ssh_brute_force": ssh_brute_force,
    "password_spraying": password_spraying,
    "success_after_failures": success_after_failures,
    "invalid_user_enumeration": invalid_user_enumeration,
    "root_login_success": root_login_success,
    "root_login_attempt": root_login_attempt,
    "distributed_attack_on_user": distributed_attack_on_user,
    "preauth_disconnect_flood": preauth_disconnect_flood,
}


def run_all_rules(df: pd.DataFrame, config: dict | None = None) -> list[Alert]:
    """Run every rule and return all alerts, oldest first.

    Rule 3 runs last because its second branch looks at alerts from rules 1, 2 and 4.
    """
    config = config or RULES_CONFIG
    alerts: list[Alert] = []
    for name, rule in RULES.items():
        if name != "success_after_failures":
            alerts.extend(rule(df, config[name]))
    alerts.extend(success_after_failures(df, config["success_after_failures"], prior_alerts=alerts))
    return sorted(alerts, key=lambda a: (a.window_start, a.rule, a.src_ip or "", a.user or ""))
