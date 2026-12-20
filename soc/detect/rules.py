"""The 7 starter detection rules. Plain Python and Pandas, no AI.

Every rule takes the events DataFrame (see alerts.events_frame) and its
settings from RULES_CONFIG, and returns a list of Alerts. Each alert keeps
the line numbers of the events that triggered it.
"""

from __future__ import annotations

from collections.abc import Callable

import pandas as pd

from soc.detect.alerts import Alert, make_alert
from soc.detect.config import RULES_CONFIG
from soc.detect.windows import Interval, burst_windows, merge_intervals


# ---------- small helpers ----------

def _only_value(rows: pd.DataFrame, column: str) -> str | None:
    """The column's value if every row has the same one, else None."""
    values = rows[column].dropna().unique()
    return str(values[0]) if len(values) == 1 else None


def _span(rows: pd.DataFrame) -> str:
    """How long the evidence lasted, as readable text ('45 s', '4 min')."""
    seconds = rows["t"].max() - rows["t"].min()
    return f"{seconds:.0f} s" if seconds < 120 else f"{seconds / 60:.0f} min"


def _burst_rule(df: pd.DataFrame, rule: str, cfg: dict, event_type: str, key: str,
                distinct: str | None, describe: Callable[[str, pd.DataFrame], str],
                only_user: str | None = None) -> list[Alert]:
    """Shared logic for 'N events (or N different values) per key in a window' rules.

    key      - column to group by (src_ip or user)
    distinct - count different values of this column instead of events
    only_user - keep only events for this user name (used for root)
    """
    events = df[(df["event_type"] == event_type) & df[key].notna()]
    if distinct:
        events = events[events[distinct].notna()]
    if only_user is not None:
        events = events[events["user"] == only_user]

    alerts = []
    for key_value, group in events.groupby(key):
        for rows in burst_windows(group, cfg["window_minutes"], cfg["threshold"], distinct):
            alerts.append(make_alert(
                rule, cfg["mitre"], cfg["severity"], rows,
                src_ip=key_value if key == "src_ip" else _only_value(rows, "src_ip"),
                user=key_value if key == "user" else _only_value(rows, "user"),
                description=describe(key_value, rows),
            ))
    return alerts


# ---------- the 7 rules ----------

def ssh_brute_force(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 1: one IP fails 10+ logins in 5 min."""
    return _burst_rule(
        df, "ssh_brute_force", cfg, "auth_fail", key="src_ip", distinct=None,
        describe=lambda ip, rows: f"{len(rows)} failed logins from {ip} in {_span(rows)}",
    )


def password_spraying(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 2: one IP fails against 5+ different users in 10 min."""
    return _burst_rule(
        df, "password_spraying", cfg, "auth_fail", key="src_ip", distinct="user",
        describe=lambda ip, rows: (f"{ip} failed logins for {rows['user'].nunique()} different users "
                                   f"in {_span(rows)}"),
    )


def success_after_failures(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 3: a login succeeds from an IP with 5+ failures in the 10 min before it."""
    limit = cfg["window_minutes"] * 60
    fails = df[(df["event_type"] == "auth_fail") & df["src_ip"].notna()]
    successes = df[(df["event_type"] == "auth_success") & df["src_ip"].notna()]
    fails_by_ip = {ip: group for ip, group in fails.groupby("src_ip")}

    alerts = []
    for ip, wins in successes.groupby("src_ip"):
        ip_fails = fails_by_ip.get(ip)
        if ip_fails is None:
            continue
        intervals: list[Interval] = []
        for label, win in wins.iterrows():
            before = ip_fails[(ip_fails["t"] >= win["t"] - limit) & (ip_fails["t"] <= win["t"])]
            if len(before) >= cfg["threshold"]:
                intervals.append((before["t"].min(), win["t"], list(before.index) + [label]))

        for _, _, labels in merge_intervals(intervals):
            rows = df.loc[labels]
            winners = rows[rows["event_type"] == "auth_success"]
            n_fails = len(rows) - len(winners)
            user = _only_value(winners, "user")
            alerts.append(make_alert(
                "success_after_failures", cfg["mitre"], cfg["severity"], rows,
                src_ip=ip, user=user,
                description=(f"Login succeeded for {user or 'a user'} from {ip} after {n_fails} "
                             f"failed logins in the previous {cfg['window_minutes']} min"),
            ))
    return alerts


def invalid_user_enumeration(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 4: one IP tries 5+ different non-existent user names in 10 min."""
    return _burst_rule(
        df, "invalid_user_enumeration", cfg, "invalid_user", key="src_ip", distinct="user",
        describe=lambda ip, rows: (f"{ip} tried {rows['user'].nunique()} non-existent user names "
                                   f"in {_span(rows)}"),
    )


def root_login_attempt(df: pd.DataFrame, cfg: dict) -> list[Alert]:
    """Rule 5: 3+ failed root logins from one IP in 10 min, or any successful root login."""
    alerts = _burst_rule(
        df, "root_login_attempt", cfg, "auth_fail", key="src_ip", distinct=None, only_user="root",
        describe=lambda ip, rows: f"{len(rows)} failed root logins from {ip} in {_span(rows)}",
    )
    root_wins = df[(df["event_type"] == "auth_success") & (df["user"] == "root")]
    for label in root_wins.index:
        rows = df.loc[[label]]
        ip = rows["src_ip"].iloc[0]
        ip = None if pd.isna(ip) else ip
        alerts.append(make_alert(
            "root_login_attempt", cfg["success_mitre"], cfg["success_severity"], rows,
            src_ip=ip, user="root",
            description=f"Successful root login from {ip or 'an unknown IP'}",
        ))
    return alerts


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
        describe=lambda ip, rows: f"{len(rows)} pre-login disconnects from {ip} in {_span(rows)}",
    )


# Rule name -> function. The order is the rule numbering in the project plan.
RULES: dict[str, Callable[[pd.DataFrame, dict], list[Alert]]] = {
    "ssh_brute_force": ssh_brute_force,
    "password_spraying": password_spraying,
    "success_after_failures": success_after_failures,
    "invalid_user_enumeration": invalid_user_enumeration,
    "root_login_attempt": root_login_attempt,
    "distributed_attack_on_user": distributed_attack_on_user,
    "preauth_disconnect_flood": preauth_disconnect_flood,
}


def run_all_rules(df: pd.DataFrame, config: dict | None = None) -> list[Alert]:
    """Run every rule and return all alerts, oldest first."""
    config = config or RULES_CONFIG
    alerts: list[Alert] = []
    for name, rule in RULES.items():
        alerts.extend(rule(df, config[name]))
    return sorted(alerts, key=lambda a: (a.window_start, a.rule, a.src_ip or "", a.user or ""))
