"""Thresholds for every detection rule, in one place so they are easy to tune.

threshold      - how many events (or distinct values) are needed to fire
window_minutes - the sliding time window
mitre          - MITRE ATT&CK technique id(s)
severity       - low, medium or high
"""

from __future__ import annotations

RULES_CONFIG: dict[str, dict] = {
    # 1. One IP fails 10+ logins in 5 min.
    "ssh_brute_force": {
        "threshold": 10, "window_minutes": 5, "mitre": "T1110.001", "severity": "medium",
    },
    # 2. One IP fails against 5+ different users in 10 min.
    "password_spraying": {
        "threshold": 5, "window_minutes": 10, "mitre": "T1110.003", "severity": "medium",
    },
    # 3. A login succeeds from an IP with 5+ failures in the 10 min before it.
    "success_after_failures": {
        "threshold": 5, "window_minutes": 10, "mitre": "T1110, T1078", "severity": "high",
    },
    # 4. One IP tries 5+ different non-existent user names in 10 min.
    "invalid_user_enumeration": {
        "threshold": 5, "window_minutes": 10, "mitre": "T1110.001", "severity": "medium",
    },
    # 5. 3+ failed root logins from one IP in 10 min, or any successful root login.
    "root_login_attempt": {
        "threshold": 3, "window_minutes": 10,
        "mitre": "T1110.001", "severity": "medium",               # failed root logins
        "success_mitre": "T1078.003", "success_severity": "high",  # any root success
    },
    # 6. 5+ different IPs fail against one user in 30 min.
    "distributed_attack_on_user": {
        "threshold": 5, "window_minutes": 30, "mitre": "T1110.001", "severity": "medium",
    },
    # 7. One IP drops 20+ connections before login in 5 min.
    # MITRE mapping not yet confirmed by sec-analyst (may be T1595).
    "preauth_disconnect_flood": {
        "threshold": 20, "window_minutes": 5, "mitre": "T1046", "severity": "low",
    },
}
