"""Thresholds for every detection rule, in one place so they are easy to tune.

threshold         - how many events (or distinct values) are needed to fire
window_minutes    - the sliding time window (edges are inclusive)
mitre             - MITRE ATT&CK technique id(s)
severity          - low, medium, high or critical
max_alert_minutes - optional; overrides MAX_ALERT_MINUTES for one rule

Count rules add up repeat_count, so "message repeated 5 times: [Failed password ...]"
counts as 5 failures. Rules that count different users or IPs do not.
"""

from __future__ import annotations

# One alert never covers more than this. A longer attack gives several alerts
# (they are joined again into one incident by soc.correlate).
MAX_ALERT_MINUTES = 60

RULES_CONFIG: dict[str, dict] = {
    # 1. One IP fails 10+ logins in 5 min.
    "ssh_brute_force": {
        "threshold": 10, "window_minutes": 5, "mitre": "T1110.001", "severity": "medium",
    },
    # 2. One IP fails against 5+ different users in 10 min.
    "password_spraying": {
        "threshold": 5, "window_minutes": 10, "mitre": "T1110.003", "severity": "medium",
    },
    # 3. A login succeeds from an IP that
    #    (a) had 5+ failures in the 10 min before it (high), or
    #    (b) fired rule 1, 2 or 4 in the 24 h before it (critical: a known attacker got in).
    "success_after_failures": {
        "threshold": 5, "window_minutes": 10, "mitre": "T1110, T1078", "severity": "high",
        "prior_alert_rules": ["ssh_brute_force", "password_spraying", "invalid_user_enumeration"],
        "prior_alert_hours": 24, "prior_alert_severity": "critical",
    },
    # 4. One IP tries 5+ different non-existent user names in 10 min.
    "invalid_user_enumeration": {
        "threshold": 5, "window_minutes": 10, "mitre": "T1110.001", "severity": "medium",
    },
    # 5a. Any successful root login. Logins from one IP within MAX_ALERT_MINUTES share an alert.
    "root_login_success": {
        "mitre": "T1078.003", "severity": "critical",
    },
    # 5b. One IP fails 5+ root logins in 10 min, over 2+ different SSH connections (sshd PIDs).
    #     One connection alone is just one client using up its tries. Context only (see correlate).
    "root_login_attempt": {
        "threshold": 5, "window_minutes": 10, "mitre": "T1110.001", "severity": "low",
        "min_distinct_pids": 2,
    },
    # 6. 5+ different IPs fail against one user in 30 min.
    "distributed_attack_on_user": {
        "threshold": 5, "window_minutes": 30, "mitre": "T1110.001", "severity": "medium",
    },
    # 7. One IP drops 20+ connections before login in 5 min (scanning).
    "preauth_disconnect_flood": {
        "threshold": 20, "window_minutes": 5, "mitre": "T1595", "severity": "low",
    },
}

# Rule name -> number shown to people (the plan numbers rule 5 as 5a and 5b).
RULE_NUMBERS: dict[str, str] = {
    "ssh_brute_force": "1",
    "password_spraying": "2",
    "success_after_failures": "3",
    "invalid_user_enumeration": "4",
    "root_login_success": "5a",
    "root_login_attempt": "5b",
    "distributed_attack_on_user": "6",
    "preauth_disconnect_flood": "7",
}
